//! A vault an older version of Bifurc left behind, as the engine reports it (`vault.list`). Vaults were removed:
//! nothing makes or unseals one any more, and what is left can only be exported and deleted (Old vaults
//! screen). The engine never sends a value to the UI, so there is none here to hold, only the *names* of the
//! secrets.

use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultKind {
    /// Its secrets are sealed with its passphrase on this device; an export opens them.
    Local,
    /// It pulled its secrets from a secret manager, where they still are; an export gives the source.
    Linked,
}

#[derive(Debug, Clone, PartialEq)]
pub struct VaultInfo {
    pub id: String,
    pub name: String,
    pub kind: VaultKind,
    /// The secrets' names: a linked vault's as this device last pulled them.
    pub secrets: Vec<String>,
    /// A linked vault's secret manager, by name; empty for a local vault.
    pub provider_label: String,
    /// Where it is kept: a local vault's file on this device, a linked vault's file in the workspace.
    pub path: String,
    /// A linked vault's source in its secret manager, as `(key, value)`.
    pub settings: Vec<(String, String)>,
}

impl VaultInfo {
    fn from_value(value: &Value) -> Option<Self> {
        let kind = match value.get("kind")?.as_str()? {
            "local" => VaultKind::Local,
            "linked" => VaultKind::Linked,
            _ => return None,
        };
        let text = |key: &str| value.get(key).and_then(Value::as_str).unwrap_or_default().to_owned();
        Some(Self {
            id: value.get("id")?.as_str()?.to_owned(),
            name: value.get("name")?.as_str()?.to_owned(),
            kind,
            secrets: value
                .get("secrets")
                .and_then(Value::as_array)
                .map(|names| names.iter().filter_map(|n| n.as_str().map(str::to_owned)).collect())
                .unwrap_or_default(),
            provider_label: value
                .get("providerLabel")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .unwrap_or_else(|| if kind == VaultKind::Linked { text("provider") } else { String::new() }),
            path: text("path"),
            settings: value
                .get("settings")
                .and_then(Value::as_object)
                .map(|map| map.iter().map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_owned())).collect())
                .unwrap_or_default(),
        })
    }

    pub fn list_from_value(value: &Value) -> Vec<Self> {
        value.as_array().map(|items| items.iter().filter_map(Self::from_value).collect()).unwrap_or_default()
    }

    pub fn is_local(&self) -> bool {
        self.kind == VaultKind::Local
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn the_engines_list_is_read_and_unknown_kinds_are_skipped() {
        let list = json!([
            {"id": "a", "name": "keys", "kind": "local", "provider": "local", "secrets": ["A", "B"],
             "path": "/data/vaults/w1/a.json"},
            {"id": "b", "name": "team", "kind": "linked", "provider": "aws", "providerLabel": "AWS Secrets Manager",
             "secrets": ["S"], "path": "vaults/b.json", "settings": { "region": "eu-west-1" }},
            {"id": "c", "name": "odd", "kind": "weird"},
        ]);
        let vaults = VaultInfo::list_from_value(&list);
        assert_eq!(vaults.len(), 2);
        assert!(vaults[0].is_local() && vaults[0].provider_label.is_empty());
        assert_eq!(vaults[0].secrets, ["A", "B"]);
        assert_eq!(vaults[1].kind, VaultKind::Linked);
        assert_eq!(vaults[1].provider_label, "AWS Secrets Manager");
        assert_eq!(vaults[1].settings, [("region".to_string(), "eu-west-1".to_string())]);
    }
}
