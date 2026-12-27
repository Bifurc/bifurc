use std::sync::Arc;

use serde_json::{Value, json};

use super::*;
use crate::{
    env::{load_merged_environment, resolve_vars},
    kernel::SessionIdentity,
    testing::scratch_data_root,
};

struct Engine(Arc<CommandRegistry>);

impl Engine {
    fn new() -> Self {
        let mut registry = CommandRegistry::new();
        register(&mut registry);
        Self(Arc::new(registry))
    }

    async fn try_as(&self, session: Option<SessionIdentity>, action: &str, payload: Value) -> Result<Value> {
        let ctx = CommandContext { registry: self.0.clone(), session };
        self.0.invoke(action, payload, ctx).await
    }

    async fn call(&self, action: &str, payload: Value) -> Value {
        self.try_as(None, action, payload).await.unwrap_or_else(|e| panic!("{action} failed: {e:?}"))
    }
}

fn session(client: &str, terminal: bool) -> Option<SessionIdentity> {
    Some(SessionIdentity {
        session_id: "s1".into(),
        client_name: Some(client.into()),
        client_info: terminal.then(|| json!({ "terminal": "yes" })),
        ..Default::default()
    })
}

const PASS: &str = "correct horse battery";

fn device_dir(ws: &str) -> std::path::PathBuf {
    crate::workspace::paths::data_dir().join("vaults").join(ws)
}

/// A local vault as an older version left it on this device.
fn left_local(ws: &str, id: &str, name: &str, secrets: &[(&str, &str)]) {
    let (mut vault, key) = store::VaultFile::create(id.into(), name, PASS, 7).unwrap();
    for (secret, value) in secrets {
        vault.set_secret(&key, secret, value).unwrap();
    }
    std::fs::create_dir_all(device_dir(ws)).unwrap();
    store::save(ws, &vault).unwrap();
}

/// A linked vault as an older version left it: its synced file and this device's link to it.
fn left_linked(ws: &str, id: &str) -> std::path::PathBuf {
    let file = crate::workspace::fs::entity_dir(ws, "vaults").join(format!("{id}.json"));
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    let vault = json!({ "id": id, "name": "stripe", "version": 1, "createdAt": 3, "provider": "1password",
        "settings": { "item": "Stripe", "vault": "Dev" } });
    std::fs::write(&file, vault.to_string()).unwrap();
    std::fs::create_dir_all(device_dir(ws)).unwrap();
    std::fs::write(device_dir(ws).join(format!("{id}.link.json")), json!({ "names": ["STRIPE_KEY"] }).to_string())
        .unwrap();
    file
}

#[tokio::test]
async fn a_local_vault_left_behind_is_listed_without_values_and_no_longer_resolves() {
    let root = scratch_data_root();
    let (ws, engine) = (root.ws_id, Engine::new());
    left_local(ws, "v1", "api_keys", &[("STRIPE", "sk_live_123456")]);

    let listed = engine.call("vault.list", json!({ "workspaceId": ws })).await;
    assert_eq!(listed[0]["name"], "api_keys");
    assert_eq!(listed[0]["kind"], "local");
    assert_eq!(listed[0]["secrets"], json!(["STRIPE"]));
    assert!(listed[0]["path"].as_str().unwrap().ends_with("v1.json"));
    assert!(!listed.to_string().contains("sk_live_123456"));

    // Requests no longer read a vault: the reference is sent as written.
    let env = load_merged_environment(ws);
    assert_eq!(resolve_vars("Bearer {{api_keys.STRIPE}}", env.as_ref()), "Bearer {{api_keys.STRIPE}}");
}

#[tokio::test]
async fn a_person_exports_a_local_vault_with_its_passphrase() {
    let root = scratch_data_root();
    let (ws, engine) = (root.ws_id, Engine::new());
    left_local(ws, "v1", "api_keys", &[("STRIPE", "sk_live_123456"), ("NOTE", "two\nlines \"quoted\"")]);
    let export = |passphrase: &str, format: &str| {
        json!({ "workspaceId": ws, "id": "v1", "passphrase": passphrase,
        "format": format })
    };

    // An agent (MCP, or the command line on a pipe) may not.
    for who in [session("mcp", false), session("cli", false)] {
        let refused = engine.try_as(who, "vault.export", export(PASS, "env")).await.unwrap_err();
        assert_eq!(refused.details.unwrap()["reason"], "vault_needs_person");
    }
    let wrong = engine.try_as(session("desktop-ui", false), "vault.export", export("wrong one", "env")).await;
    assert_eq!(wrong.unwrap_err().code, ErrorCode::Forbidden);

    let text = engine.try_as(session("cli", true), "vault.export", export(PASS, "env")).await.unwrap();
    assert_eq!(text["count"], 2);
    let text = text["text"].as_str().unwrap();
    assert!(text.contains("STRIPE=\"sk_live_123456\"\n"), "{text}");
    assert!(text.contains(r#"NOTE="two\nlines \"quoted\"""#), "{text}");

    let json = engine.try_as(session("cli", true), "vault.export", export(PASS, "json")).await.unwrap();
    let doc: Value = serde_json::from_str(json["text"].as_str().unwrap()).unwrap();
    assert_eq!(doc["secrets"]["NOTE"], "two\nlines \"quoted\"");

    // To a file the person chose: only its owner reads it.
    let out = root.dir.path().join("api_keys.env");
    let mut to_file = export(PASS, "env");
    to_file["path"] = json!(out.to_string_lossy());
    let written = engine.try_as(session("desktop-ui", false), "vault.export", to_file).await.unwrap();
    assert!(written.get("text").is_none(), "the values go to the file only");
    assert!(std::fs::read_to_string(&out).unwrap().contains("sk_live_123456"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&out).unwrap().permissions().mode() & 0o777, 0o600);
    }
    let mut relative = export(PASS, "env");
    relative["path"] = json!("api_keys.env");
    assert!(engine.try_as(session("desktop-ui", false), "vault.export", relative).await.is_err());
}

#[tokio::test]
async fn wrong_passphrases_are_throttled() {
    let root = scratch_data_root();
    let (ws, engine) = (root.ws_id, Engine::new());
    left_local(ws, "v1", "keys", &[("A", "value-a")]);
    let wrong = json!({ "workspaceId": ws, "id": "v1", "passphrase": "not it at all" });
    for _ in 0..FREE_ATTEMPTS {
        let error = engine.try_as(None, "vault.export", wrong.clone()).await.unwrap_err();
        assert_ne!(error.details.as_ref().map(|d| d["reason"].clone()), Some(json!("throttled")));
    }
    let throttled = engine.try_as(None, "vault.export", wrong).await.unwrap_err();
    assert_eq!(throttled.details.unwrap()["reason"], "throttled");
}

#[tokio::test]
async fn a_linked_vault_left_behind_exports_its_source_and_deletes_with_its_link() {
    let root = scratch_data_root();
    let (ws, engine) = (root.ws_id, Engine::new());
    let file = left_linked(ws, "v2");

    let listed = engine.call("vault.list", json!({ "workspaceId": ws })).await;
    assert_eq!(listed[0]["kind"], "linked");
    assert_eq!(listed[0]["providerLabel"], "1Password");
    assert_eq!(listed[0]["settings"]["item"], "Stripe");
    assert_eq!(listed[0]["secrets"], json!(["STRIPE_KEY"]));

    let export = json!({ "workspaceId": ws, "id": "v2", "format": "json" });
    let out = engine.try_as(session("cli", true), "vault.export", export).await.unwrap();
    let doc: Value = serde_json::from_str(out["text"].as_str().unwrap()).unwrap();
    assert_eq!(doc["provider"], "1password");
    assert_eq!(doc["settings"], json!({ "item": "Stripe", "vault": "Dev" }));
    let env = json!({ "workspaceId": ws, "id": "v2" });
    let text = engine.try_as(session("cli", true), "vault.export", env).await.unwrap();
    assert!(text["text"].as_str().unwrap().contains("from 1Password"));

    let delete = json!({ "workspaceId": ws, "id": "v2" });
    assert!(engine.try_as(session("mcp", false), "vault.delete", delete.clone()).await.is_err());
    assert!(file.exists(), "an agent deletes nothing");
    engine.try_as(session("desktop-ui", false), "vault.delete", delete).await.unwrap();
    assert!(!file.exists());
    assert!(!device_dir(ws).join("v2.link.json").exists());
    assert_eq!(engine.call("vault.list", json!({ "workspaceId": ws })).await, json!([]));
}

#[tokio::test]
async fn a_vault_kept_in_the_repository_moves_to_this_device_and_exports_from_there() {
    let root = scratch_data_root();
    let (ws, engine) = (root.ws_id, Engine::new());
    // What a much older version wrote: a sealed vault in the workspace's repository.
    let (mut old, key) = store::VaultFile::create("old1".into(), "legacy", PASS, 0).unwrap();
    old.set_secret(&key, "TOKEN", "t0ken-value").unwrap();
    let repo_file = crate::workspace::fs::entity_dir(ws, "vaults").join("old1.json");
    std::fs::create_dir_all(repo_file.parent().unwrap()).unwrap();
    std::fs::write(&repo_file, serde_json::to_string(&old).unwrap()).unwrap();

    let listed = engine.call("vault.list", json!({ "workspaceId": ws })).await;
    assert!(!repo_file.exists(), "no longer in the repository");
    assert!(device_dir(ws).join("old1.json").exists());
    assert_eq!(listed[0]["kind"], "local");

    let export = json!({ "workspaceId": ws, "id": "old1", "passphrase": PASS });
    let out = engine.call("vault.export", export).await;
    assert!(out["text"].as_str().unwrap().contains("TOKEN=\"t0ken-value\""));

    engine.call("vault.delete", json!({ "workspaceId": ws, "id": "old1" })).await;
    assert!(!device_dir(ws).join("old1.json").exists());
}
