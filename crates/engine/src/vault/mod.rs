//! What is left of vaults. Vaults were removed from Bifurc: nothing makes, unseals or reads one into a request
//! any more, and `{{vault.secret}}` is sent as written. Secrets are environment variables now (`env set`), or
//! stay in a secret manager and reach a program through that manager's own command line (`op run`,
//! `doppler run`, …).
//!
//! An older version may have left vault files behind (see `store`): a **local** vault's values sealed with its
//! passphrase on this device, or a **linked** vault's source in a secret manager, synced in the workspace. They
//! are not deleted for the user. A person can list them (`vault.list`), export one (`vault.export`: a local
//! vault's values with its passphrase, a linked vault's source), and delete one (`vault.delete`). An agent can
//! list them, but not export or delete one.

mod crypto;
mod store;

use std::{
    collections::HashMap,
    sync::{LazyLock, Mutex},
};

use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use store::Vault;

use crate::{
    kernel::{CommandContext, CommandRegistry},
    protocol::{EngineError, ErrorCode, Result},
    utils::json::{opt_str, str_of},
};

/// Serialises reading and removing vault files: the commands below run on the blocking pool.
static FILE_LOCK: Mutex<()> = Mutex::new(());

async fn blocking<T: Send + 'static>(work: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    tokio::task::spawn_blocking(move || {
        let _guard = FILE_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        work()
    })
    .await
    .map_err(|e| {
        EngineError::engine(format!("The vault task failed: {e}"))
            .keyed("vault.task_failed", json!({ "detail": e.to_string() }))
    })?
}

/// Moves the vaults a much older version kept in the workspace's repository to this device, and commits their
/// removal (pushing it, with a remote) so their sealed values stop being synced. They can then be exported like
/// any vault left on this device. Their old copies stay in the repository's history.
pub fn move_off_repository(ws_id: &str) {
    let moved = store::migrate(ws_id);
    if moved.is_empty() {
        return;
    }
    for (path, _) in &moved {
        changed_event(ws_id, path.trim_start_matches("vaults/").trim_end_matches(".json"));
    }
    if !crate::workspace::git_store::is_repo(ws_id) {
        return;
    }
    let Ok(runtime) = tokio::runtime::Handle::try_current() else { return };
    let ws_id = ws_id.to_string();
    let names: Vec<String> = moved.iter().map(|(_, name)| name.clone()).collect();
    let paths: Vec<String> = moved.into_iter().map(|(path, _)| path).collect();
    runtime.spawn(async move {
        let message = format!("Vault {} moved to this device; it is no longer synced", names.join(", "));
        // A workspace this account may not push to keeps the deletion as a change of its own.
        let _ = crate::gitops::sync_changes(&ws_id, &paths, Some(message)).await;
        crate::runtime::entity_status::emit_entity_status(&ws_id);
    });
}

/// The secret managers a linked vault could pull from, by the id its file names.
fn provider_label(id: &str) -> Option<&'static str> {
    Some(match id {
        "1password" => "1Password",
        "aws" => "AWS Secrets Manager",
        "azure" => "Azure Key Vault",
        "gcp" => "Google Secret Manager",
        "hashicorp" => "HashiCorp Vault",
        "openbao" => "OpenBao",
        "bitwarden" => "Bitwarden Secrets Manager",
        "doppler" => "Doppler",
        _ => return None,
    })
}

/// A vault as clients see it: what it is and the names of its secrets, never a value.
fn summary(ws_id: &str, vault: &Vault) -> Value {
    let mut out = json!({
        "id": vault.id(),
        "name": vault.name(),
        "provider": vault.provider(),
        "secrets": vault.secret_names(),
        "createdAt": vault.created_at(),
        "workspaceId": ws_id,
    });
    match vault {
        Vault::Local(_) => {
            out["kind"] = json!("local");
            out["path"] = json!(store::local_path(ws_id, vault.id()).to_string_lossy());
        }
        Vault::Linked(linked) => {
            out["kind"] = json!("linked");
            out["path"] = json!(store::rel_path(&linked.id));
            out["settings"] = Value::Object(linked.settings.clone());
            out["providerLabel"] = json!(provider_label(&linked.provider));
        }
    }
    out
}

/// The `{{vault.secret}}` references left in `text`, as written, without repeats: they no longer resolve, and a
/// send says so. `{{random.*}}` is not one.
pub fn leftover_references(text: &str) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("{{") {
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else { break };
        let inner = &after[..end];
        if let Some((vault, secret)) = inner.split_once('.') {
            let word = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
            if word(vault) && word(secret) && !vault.eq_ignore_ascii_case("random") {
                let reference = format!("{{{{{inner}}}}}");
                if !found.contains(&reference) {
                    found.push(reference);
                }
            }
        }
        rest = &after[end + 2..];
    }
    found
}

fn changed_event(ws_id: &str, id: &str) {
    crate::kernel::bus::bus().emit("vault.changed", json!({ "workspaceId": ws_id, "id": id }));
}

/// Exporting a vault's values and deleting what is left of one are a person's to do: the desktop app, or the
/// command line at a terminal. An agent works through the command line's pipes or MCP. Calls made inside the
/// engine have no session and are its own.
fn require_person(ctx: &CommandContext) -> Result<()> {
    let Some(session) = &ctx.session else { return Ok(()) };
    let at_terminal =
        session.client_info.as_ref().and_then(|info| info.get("terminal")).and_then(Value::as_str) == Some("yes");
    match session.client_name.as_deref() {
        Some("desktop-ui") => Ok(()),
        Some("cli") if at_terminal => Ok(()),
        _ => Err(EngineError::with_details(
            ErrorCode::Forbidden,
            "Only a person exports or deletes an old vault: do this in Bifurc, or in a terminal.",
            json!({ "reason": "vault_needs_person" }),
        )
        .keyed("vault.needs_person", json!({}))),
    }
}

/// How many wrong passphrases in a row a vault takes before it makes the next attempt wait.
const FREE_ATTEMPTS: u32 = 3;
const MAX_WAIT_SECS: u64 = 60;

#[derive(Default)]
struct Failures {
    count: u32,
    last: Option<std::time::Instant>,
}

static FAILURES: LazyLock<Mutex<HashMap<(String, String), Failures>>> = LazyLock::new(Mutex::default);

/// Seconds a caller must still wait before trying a passphrase on this vault; 0 when it may try now. After
/// three wrong ones the wait doubles with each, up to a minute, and a right one resets it.
fn attempt_wait_secs(ws_id: &str, vault_id: &str) -> u64 {
    let failures = FAILURES.lock().unwrap_or_else(|p| p.into_inner());
    let Some(entry) = failures.get(&(ws_id.to_string(), vault_id.to_string())) else { return 0 };
    if entry.count < FREE_ATTEMPTS {
        return 0;
    }
    let wait = (1u64 << (entry.count - FREE_ATTEMPTS).min(6)).min(MAX_WAIT_SECS);
    let waited = entry.last.map(|t| t.elapsed().as_secs()).unwrap_or(wait);
    wait.saturating_sub(waited)
}

fn attempt_failed(ws_id: &str, vault_id: &str) {
    let mut failures = FAILURES.lock().unwrap_or_else(|p| p.into_inner());
    let entry = failures.entry((ws_id.to_string(), vault_id.to_string())).or_default();
    entry.count += 1;
    entry.last = Some(std::time::Instant::now());
}

fn attempt_succeeded(ws_id: &str, vault_id: &str) {
    FAILURES.lock().unwrap_or_else(|p| p.into_inner()).remove(&(ws_id.to_string(), vault_id.to_string()));
}

/// A local vault's values, when `passphrase` is right. Wrong ones are counted: after a few the vault asks to wait.
fn open_local(ws_id: &str, vault: &store::VaultFile, passphrase: &str) -> Result<Vec<(String, Zeroizing<String>)>> {
    let wait = attempt_wait_secs(ws_id, &vault.id);
    if wait > 0 {
        return Err(EngineError::with_details(
            ErrorCode::Forbidden,
            format!("Too many wrong passphrases. Try again in {wait} s."),
            json!({ "reason": "throttled", "retryAfterSecs": wait }),
        )
        .keyed("vault.throttled", json!({ "seconds": wait })));
    }
    match vault.unlock(passphrase) {
        Ok(key) => {
            attempt_succeeded(ws_id, &vault.id);
            let values = vault.read_all(&key);
            if values.len() != vault.secrets.len() {
                return Err(EngineError::engine("Some secrets in this vault do not open with its passphrase.")
                    .keyed("vault.unreadable", json!({})));
            }
            Ok(values)
        }
        Err(error) => {
            if error.code == ErrorCode::Forbidden {
                attempt_failed(ws_id, &vault.id);
            }
            Err(error)
        }
    }
}

/// Text for a `.env` file: `NAME="value"`, with `\`, `"` and line breaks escaped.
fn dotenv_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// What an export writes: a `.env` file (`env`, the default) or JSON (`json`).
fn export_text(vault: &Vault, values: &[(String, Zeroizing<String>)], format: &str) -> Zeroizing<String> {
    let text = match (vault, format) {
        (Vault::Local(local), "json") => {
            let secrets: Map<String, Value> =
                values.iter().map(|(name, value)| (name.clone(), json!(value.as_str()))).collect();
            let doc = json!({ "vault": local.name, "kind": "local", "secrets": secrets });
            serde_json::to_string_pretty(&doc).unwrap_or_default() + "\n"
        }
        (Vault::Local(local), _) => {
            let mut text = format!("# The secrets of the Bifurc vault \"{}\". Keep this file private.\n", local.name);
            for (name, value) in values {
                text.push_str(&format!("{name}={}\n", dotenv_value(value)));
            }
            text
        }
        (Vault::Linked(linked), "json") => {
            let doc = json!({
                "vault": linked.name,
                "kind": "linked",
                "provider": linked.provider,
                "providerLabel": provider_label(&linked.provider),
                "settings": linked.settings,
                "secrets": linked.names,
            });
            serde_json::to_string_pretty(&doc).unwrap_or_default() + "\n"
        }
        (Vault::Linked(linked), _) => {
            let label = provider_label(&linked.provider).unwrap_or(&linked.provider);
            let mut text = format!(
                "# The Bifurc vault \"{}\" pulled its secrets from {label}, where they still are.\n# Its source there:\n",
                linked.name
            );
            for (key, value) in &linked.settings {
                text.push_str(&format!(
                    "#   {key} = {}\n",
                    value.as_str().map(str::to_string).unwrap_or(value.to_string())
                ));
            }
            if !linked.names.is_empty() {
                text.push_str(&format!("# The secrets it last pulled on this device: {}\n", linked.names.join(", ")));
            }
            text
        }
    };
    Zeroizing::new(text)
}

/// Writes an export to `path`, readable by its owner alone where the platform says so.
fn write_export(path: &std::path::Path, text: &str) -> Result<()> {
    let failed = |e: std::io::Error| {
        EngineError::engine(format!("Couldn't write {}: {e}", path.display()))
            .keyed("vault.export_failed", json!({ "path": path.display().to_string(), "detail": e.to_string() }))
    };
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(failed)?;
    std::io::Write::write_all(&mut file, text.as_bytes()).map_err(failed)
}

pub fn register(registry: &mut CommandRegistry) {
    // The vaults an older version left in this workspace: their names, kinds and secret names, never a value.
    registry.register("vault.list", |params, _| async move {
        let ws_id = str_of(&params, "workspaceId").to_string();
        blocking(move || {
            move_off_repository(&ws_id);
            Ok(Value::Array(store::list(&ws_id).iter().map(|vault| summary(&ws_id, vault)).collect()))
        })
        .await
    });

    // One vault's data, for a person: a local vault's values (it takes its `passphrase`), a linked vault's source.
    // With `path` the engine writes the file and returns where; without, the text comes back to the terminal.
    registry.register("vault.export", |params, ctx| async move {
        require_person(&ctx)?;
        let ws_id = str_of(&params, "workspaceId").to_string();
        let id = str_of(&params, "id").to_string();
        let passphrase = Zeroizing::new(str_of(&params, "passphrase").to_string());
        let format = match opt_str(&params, "format").unwrap_or("env") {
            "json" => "json",
            "env" => "env",
            other => {
                return Err(EngineError::bad_request(format!("\"{other}\" is not an export format (env or json)."))
                    .keyed("vault.export_format", json!({ "format": other })));
            }
        };
        let path = opt_str(&params, "path").filter(|p| !p.is_empty()).map(std::path::PathBuf::from);
        if path.as_ref().is_some_and(|p| !p.is_absolute()) {
            return Err(EngineError::bad_request("The export path must be absolute.")
                .keyed("vault.export_path_relative", json!({})));
        }
        blocking(move || {
            let vault = store::get(&ws_id, &id)?;
            let values = match &vault {
                Vault::Local(local) => open_local(&ws_id, local, &passphrase)?,
                Vault::Linked(_) => Vec::new(),
            };
            let text = export_text(&vault, &values, format);
            let mut out = json!({ "id": vault.id(), "name": vault.name(), "kind": summary(&ws_id, &vault)["kind"],
                "count": values.len() });
            match path {
                Some(path) => {
                    write_export(&path, &text)?;
                    out["path"] = json!(path.to_string_lossy());
                }
                None => out["text"] = json!(text.as_str()),
            }
            Ok(out)
        })
        .await
    });

    // Deletes what is left of a vault: a local vault's file, or a linked vault's source and this device's link
    // to it. A linked vault's file was synced, so its removal is committed (and pushed, with a remote).
    registry.register("vault.delete", |params, ctx| async move {
        require_person(&ctx)?;
        let ws_id = str_of(&params, "workspaceId").to_string();
        let id = str_of(&params, "id").to_string();
        let (ws, vault_id) = (ws_id.clone(), id.clone());
        let vault = blocking(move || {
            let vault = store::get(&ws, &vault_id)?;
            store::delete(&ws, &vault_id)?;
            changed_event(&ws, &vault_id);
            Ok(vault)
        })
        .await?;
        if let Vault::Linked(linked) = &vault
            && crate::workspace::git_store::is_repo(&ws_id)
        {
            let message = format!("Remove the old vault {}", linked.name);
            let _ = crate::gitops::sync_changes(&ws_id, &[store::rel_path(&id)], Some(message)).await;
            crate::runtime::entity_status::emit_entity_status(&ws_id);
        }
        Ok(json!({ "ok": true }))
    });
}

#[cfg(test)]
mod tests;
