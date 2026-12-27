//! Old vaults: what older versions left of vaults, which were removed. Shown only while there is one; exported,
//! then deleted.

use serde_json::json;

use super::{fixtures, open_empty};
use crate::shell::Screen;
use crate::test_support::Ui;

/// The populated window with two vaults an older version left.
fn open_with_old_vaults(cx: &mut gpui_kit::TestAppContext) -> Ui {
    Ui::open(cx, |fake| {
        fixtures::populated(fake);
        fixtures::old_vaults(fake);
    })
}

#[gpui_kit::test]
fn without_old_vaults_the_sidebar_has_no_vaults_entry(cx: &mut gpui_kit::TestAppContext) {
    let mut ui = open_empty(cx);
    ui.show(Screen::Requests);
    // Reached anyway (a stale shortcut), the screen says there is nothing left.
    ui.show(Screen::Vaults);
    assert!(ui.has("empty-state"));
    assert!(!ui.has("export-vault"));
}

#[gpui_kit::test]
fn old_vaults_are_listed_with_a_notice_and_their_secret_names(cx: &mut gpui_kit::TestAppContext) {
    let mut ui = open_with_old_vaults(cx);
    ui.show(Screen::Vaults);
    assert!(ui.has("vaults-removed"));
    assert!(ui.has("vault-vt1") && ui.has("vault-vt3"));
    assert!(ui.has("export-vault") && ui.has("delete-vault"));
    // Nothing that made, unsealed or used a vault is left.
    for gone in ["new-vault", "unseal", "seal", "add-secret", "rename-vault", "change-passphrase"] {
        assert!(!ui.has(gone), "{gone}");
    }
}

#[gpui_kit::test]
fn a_local_vault_is_exported_with_its_passphrase_to_the_file_picked(cx: &mut gpui_kit::TestAppContext) {
    let mut ui = open_with_old_vaults(cx);
    ui.fake.reply(
        "vault.export",
        json!({"id": "vt1", "name": "Prod", "kind": "local", "count": 2,
        "path": "/home/me/Prod.env"}),
    );
    ui.show(Screen::Vaults);
    ui.fake.forget_calls();
    ui.click("export-vault");
    ui.answer_prompt(&["correct horse"]);
    assert!(ui.fake.sent("vault.export").is_empty(), "the file comes first");
    ui.cx.simulate_new_path_selection(|_| Some(std::path::PathBuf::from("/home/me/Prod.env")));
    ui.settle();
    assert_eq!(
        ui.fake.sent("vault.export"),
        [json!({"workspaceId": "w1", "id": "vt1", "format": "env", "path": "/home/me/Prod.env",
            "passphrase": "correct horse"})]
    );
}

#[gpui_kit::test]
fn a_linked_vault_exports_its_source_without_a_passphrase(cx: &mut gpui_kit::TestAppContext) {
    let mut ui = open_with_old_vaults(cx);
    ui.fake.reply(
        "vault.export",
        json!({"id": "vt3", "name": "Team", "kind": "linked", "count": 0,
        "path": "/home/me/Team.env"}),
    );
    ui.show(Screen::Vaults);
    ui.click("vault-vt3");
    ui.fake.forget_calls();
    ui.click("export-vault");
    ui.cx.simulate_new_path_selection(|_| Some(std::path::PathBuf::from("/home/me/Team.env")));
    ui.settle();
    assert_eq!(
        ui.fake.sent("vault.export"),
        [json!({"workspaceId": "w1", "id": "vt3", "format": "env", "path": "/home/me/Team.env"})]
    );
}

#[gpui_kit::test]
fn deleting_an_old_vault_asks_first(cx: &mut gpui_kit::TestAppContext) {
    let mut ui = open_with_old_vaults(cx);
    ui.fake.reply("vault.delete", json!({"ok": true}));
    ui.show(Screen::Vaults);
    ui.fake.forget_calls();
    ui.click("delete-vault");
    assert!(ui.fake.sent("vault.delete").is_empty());
    ui.press("enter");
    assert_eq!(ui.fake.sent("vault.delete"), [json!({"workspaceId": "w1", "id": "vt1"})]);
}
