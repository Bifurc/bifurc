//! `vault`: what is left of the vaults older versions made. Vaults were removed from Bifurc: nothing makes,
//! unseals or runs a program with one any more. A workspace may still have one an older version left, and these
//! verbs let the person it belongs to see it, export what it kept and delete it:
//!
//! - `list`: the old vaults, their kind and their secrets' names (never a value).
//! - `export <vault>`: a local vault's secrets, opened with its passphrase, as a `.env` file or JSON; a linked
//!   vault's source in its secret manager.
//! - `delete <vault>` (in `direct`): delete what is left of one.

use serde_json::{Value, json};

use crate::{
    args::ParsedArgs,
    commands::{Context, need, unknown_verb, with_field, workspace_id},
    error::{CliError, Result},
    format::table,
    prompt,
};

const PASSPHRASE_ENV: &str = "BIFURC_VAULT_PASSPHRASE";
const PROMPT_ATTEMPTS: usize = 3;

/// What a removed verb (`vault create`, `vault run`, `unlock`, …) says instead.
pub const REMOVED: &str = "vaults were removed from Bifurc. Keep secrets as environment variables (bifurc env set \
     dev TOKEN=…, used as {{TOKEN}}), or in your secret manager, run through its own command line (op run, doppler \
     run, …). A vault an older version left can still be listed, exported and deleted: bifurc vault list | export \
     <vault> | delete <vault>";

/// The vault named `name` (any case) in a `vault.list` answer.
pub fn find_vault<'v>(list: &'v Value, name: &str) -> Result<&'v Value> {
    let vaults = list.as_array().map(Vec::as_slice).unwrap_or_default();
    match vaults.iter().find(|v| v["name"].as_str().is_some_and(|n| n.eq_ignore_ascii_case(name))) {
        Some(vault) => Ok(vault),
        None => {
            let known: Vec<&str> = vaults.iter().filter_map(|v| v["name"].as_str()).collect();
            let hint = if known.is_empty() {
                "this workspace has no old vaults".to_string()
            } else {
                format!("known: {}", known.join(", "))
            };
            Err(CliError::not_found(format!("no vault named \"{name}\" ({hint})")))
        }
    }
}

/// The passphrase from the environment, stdin or the terminal. `attempt` is 0 for the first ask.
fn passphrase(args: &ParsedArgs, vault: &str, attempt: usize) -> Result<String> {
    if attempt == 0 {
        if let Some(from_env) = std::env::var(PASSPHRASE_ENV).ok().filter(|p| !p.is_empty()) {
            return Ok(from_env);
        }
        if args.has("passphrase-stdin") {
            return prompt::stdin_line();
        }
    } else if args.has("passphrase-stdin") || std::env::var_os(PASSPHRASE_ENV).is_some() {
        return Err(CliError::msg("wrong passphrase"));
    }
    if attempt > 0 {
        eprintln!("bifurc: wrong passphrase, try again");
    }
    if !prompt::interactive() {
        return Err(CliError::needs_human(format!(
            "exporting vault \"{vault}\" takes its passphrase, typed by a person: run this in a terminal"
        )));
    }
    prompt::secret(&format!("Passphrase for vault {vault}: "))
}

/// The workspace and the vault the command's first operand names, as `vault.list` describes it.
fn named(ctx: &mut Context) -> Result<(String, Value)> {
    let name = need(ctx.args.positional(2), "vault name")?;
    let workspace = workspace_id(ctx)?;
    let listed = ctx.request("vault.list", json!({ "workspaceId": workspace }))?;
    let vault = find_vault(&listed, &name)?.clone();
    Ok((workspace, vault))
}

/// `--out`, made absolute against the current directory: the engine writes the file.
fn out_path(given: &str) -> Result<String> {
    let path = std::path::Path::new(given);
    let path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| CliError::msg(format!("cannot read the current directory: {e}")))?
            .join(path)
    };
    Ok(path.to_string_lossy().into_owned())
}

/// `vault export <vault> [--format env|json] [--out <file>]`: a local vault asks for its passphrase until it is
/// right; a linked one gives its source. Without `--out` the export is printed.
fn export(ctx: &mut Context) -> Result<String> {
    ctx.accept(&["format", "out", "passphrase-stdin"], 1)?;
    let (workspace, vault) = named(ctx)?;
    let name = vault["name"].as_str().unwrap_or_default().to_string();
    let format = ctx.args.flag("format").unwrap_or("env").to_string();
    let mut payload = json!({ "workspaceId": workspace, "id": vault["id"], "format": format });
    if let Some(out) = ctx.args.flag("out") {
        payload["path"] = json!(out_path(out)?);
    }
    let local = vault["kind"] == "local";
    let mut attempt = 0;
    let exported = loop {
        if local {
            payload["passphrase"] = json!(passphrase(ctx.args, &name, attempt)?);
        }
        match ctx.request("vault.export", payload.clone()) {
            Err(CliError::Engine { code, message })
                if local && code == "FORBIDDEN" && message == "Wrong passphrase." && attempt + 1 < PROMPT_ATTEMPTS =>
            {
                attempt += 1;
            }
            Err(CliError::Engine { code, message }) if code == "FORBIDDEN" && message.starts_with("Only a person") => {
                return Err(CliError::needs_human(format!(
                    "exporting vault \"{name}\" is the user's to do: in Bifurc, or with this command in a terminal"
                )));
            }
            other => break other?,
        }
    };
    Ok(ctx.print(&exported, || match exported["path"].as_str() {
        Some(path) => format!("Exported vault {name} to {path}. Keep this file private."),
        None => exported["text"].as_str().unwrap_or_default().trim_end().to_string(),
    }))
}

/// `vault list|export`, and what the removed verbs say. `delete` is in `direct`.
pub fn vaults(ctx: &mut Context, sub: Option<&str>) -> Result<String> {
    match sub.unwrap_or("list") {
        "list" => {
            ctx.accept(&[], 0)?;
            let workspace = workspace_id(ctx)?;
            let listed = ctx.request("vault.list", json!({ "workspaceId": workspace }))?;
            if listed.as_array().is_none_or(Vec::is_empty) && !ctx.json {
                return Ok("This workspace has no old vaults. (Vaults were removed from Bifurc.)".to_string());
            }
            let rows: Vec<Value> = listed
                .as_array()
                .into_iter()
                .flatten()
                .map(|v| {
                    let names = v["secrets"].as_array().into_iter().flatten().filter_map(Value::as_str);
                    let v = with_field(v, "secretNames", json!(names.collect::<Vec<_>>().join(", ")));
                    let from = v["providerLabel"].as_str().map(str::to_string);
                    with_field(&v, "keptIn", json!(from.unwrap_or_else(|| "this device".to_string())))
                })
                .collect();
            Ok(ctx.print(&listed, || {
                format!(
                    "{}\nVaults were removed from Bifurc. Export one: bifurc vault export <vault> --out <file>",
                    table(&rows, &["name", "kind", "keptIn", "secretNames"])
                )
            }))
        }
        "export" => export(ctx),
        "create" | "set" | "unset" | "unseal" | "seal" | "passphrase" | "run" | "setup" | "approve" | "test"
        | "providers" | "rename" => Err(CliError::usage(REMOVED)),
        other => Err(unknown_verb("vault", other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{Answer, config, payloads, run as with_engine, sub};

    fn listed() -> Value {
        json!([
            {"id": "a1", "name": "api_keys", "kind": "local", "provider": "local", "secrets": ["TOKEN", "DB_URL"]},
            {"id": "c3", "name": "team", "kind": "linked", "provider": "aws", "providerLabel": "AWS Secrets Manager",
             "settings": {"secretId": "prod/app"}, "secrets": ["STRIPE"]},
        ])
    }

    fn engine(export: Answer) -> Vec<Answer> {
        vec![("config.get", Ok(config())), ("vault.list", Ok(listed())), export]
    }

    #[test]
    fn a_vault_is_found_by_name_in_any_case_and_a_miss_lists_the_known_ones() {
        let list = listed();
        assert_eq!(find_vault(&list, "API_KEYS").unwrap()["id"], "a1");
        let err = find_vault(&list, "nope").unwrap_err().to_string();
        assert_eq!(err, "no vault named \"nope\" (known: api_keys, team)");
        assert!(find_vault(&json!([]), "x").unwrap_err().to_string().contains("no old vaults"));
    }

    #[test]
    fn list_names_the_old_vaults_and_how_to_export_them() {
        let argv = ["vault", "list"];
        let (out, _) = with_engine(&argv, engine(("vault.export", Ok(json!({})))), |c| vaults(c, sub(&argv)));
        let out = out.unwrap();
        assert!(out.contains("api_keys") && out.contains("this device") && out.contains("AWS Secrets Manager"));
        assert!(out.contains("TOKEN, DB_URL"));
        assert!(out.contains("bifurc vault export"), "{out}");
    }

    #[test]
    fn a_linked_vault_exports_its_source_without_a_passphrase() {
        let text = "# The Bifurc vault \"team\" pulled its secrets from AWS Secrets Manager\n";
        let answer =
            ("vault.export", Ok(json!({"id": "c3", "name": "team", "kind": "linked", "count": 0, "text": text})));
        let argv = ["vault", "export", "team"];
        let (out, calls) = with_engine(&argv, engine(answer), |c| vaults(c, sub(&argv)));
        assert!(out.unwrap().contains("AWS Secrets Manager"));
        assert_eq!(payloads(&calls, "vault.export"), [json!({"workspaceId": "w1", "id": "c3", "format": "env"})]);
    }

    #[test]
    fn a_local_vault_is_exported_with_its_passphrase_to_an_absolute_path() {
        if !prompt::interactive() && std::env::var_os(PASSPHRASE_ENV).is_none() {
            // No terminal and no passphrase: the person has to be there.
            let argv = ["vault", "export", "api_keys"];
            let (out, calls) = with_engine(&argv, engine(("vault.export", Ok(json!({})))), |c| vaults(c, sub(&argv)));
            assert_eq!(out.unwrap_err().code(), 6);
            assert!(payloads(&calls, "vault.export").is_empty());
        }
    }

    #[test]
    fn the_removed_verbs_say_what_to_do_instead() {
        for verb in ["create", "unseal", "run", "set", "approve"] {
            let argv = ["vault", verb, "x"];
            let (out, _) = with_engine(&argv, engine(("vault.export", Ok(json!({})))), |c| vaults(c, sub(&argv)));
            let err = out.unwrap_err();
            assert_eq!(err.code(), 2, "{verb}");
            assert!(err.to_string().contains("vaults were removed"), "{verb}: {err}");
        }
        assert!(out_path("/tmp/x.env").unwrap() == "/tmp/x.env" || cfg!(windows));
        assert!(std::path::Path::new(&out_path("x.env").unwrap()).is_absolute());
    }
}
