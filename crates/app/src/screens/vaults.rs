//! The Old vaults screen: what older versions left of vaults, which were removed from Bifurc.
//!
//! Nothing here makes, unseals or uses a vault. It lists the vaults this workspace still has files of, by name
//! and with their secrets' *names* (the engine never sends a value), and lets the user get at what they kept:
//! a local vault's secrets are exported, opened with its passphrase, to a `.env` file the user picks (the
//! engine writes it, readable by its owner only); a linked vault's export says where in its secret manager it
//! pulled from. Then the vault can be deleted. The shell shows this screen only while there is one.

use gpui_kit::component::{
    ActiveTheme as _, Sizable as _,
    alert::Alert,
    button::{Button, ButtonVariants as _},
    h_flex,
    list::ListItem,
    tag::Tag,
    v_flex,
};
use gpui_kit::{
    Context, Entity, InteractiveElement as _, IntoElement, ParentElement as _, Render, StatefulInteractiveElement as _,
    Styled as _, Subscription, TestSupportExt as _, Window, div,
};
use serde_json::{Value, json};

use crate::{
    app_model::AppModel,
    components::{
        EntityAction,
        binary::choose_save_path,
        dialogs::{PromptField, confirm_danger, prompt},
        master_detail::{list_rows, master_detail},
        page,
    },
    engine::{call, failure},
    i18n::{t, t_with},
    model::vault::VaultInfo,
};

pub struct VaultsScreen {
    model: Entity<AppModel>,
    selected: Option<String>,
    _subscription: Subscription,
}

impl VaultsScreen {
    pub fn new(model: Entity<AppModel>, cx: &mut Context<Self>) -> Self {
        let subscription = cx.observe(&model, |this, _, cx| {
            this.keep_selection(cx);
            cx.notify();
        });
        let mut this = Self { model, selected: None, _subscription: subscription };
        this.keep_selection(cx);
        this
    }

    /// Keeps the detail pane on a vault that exists.
    fn keep_selection(&mut self, cx: &gpui_kit::App) {
        let vaults = self.model.read(cx).vaults();
        if !self.selected.as_deref().is_some_and(|id| vaults.iter().any(|v| v.id == id)) {
            self.selected = vaults.first().map(|v| v.id.clone());
        }
    }

    fn vault(&self, cx: &gpui_kit::App) -> Option<VaultInfo> {
        let id = self.selected.as_deref()?;
        self.model.read(cx).vaults().iter().find(|v| v.id == id).cloned()
    }

    fn notice(&mut self, text: String, cx: &mut Context<Self>) {
        self.model.update(cx, |model, cx| model.notice(text, cx));
    }

    fn report(&mut self, what: &str, message: String, cx: &mut Context<Self>) {
        self.notice(t_with("vaults.report", &[("what", &what), ("message", &message)]), cx);
    }

    fn workspace(&self, cx: &gpui_kit::App) -> String {
        self.model.read(cx).workspace_id().to_owned()
    }

    /// Exports `vault` to `path`: the engine opens a local vault with `passphrase` and writes the file itself.
    pub fn export_to(
        &mut self,
        vault: VaultInfo,
        passphrase: Option<String>,
        path: std::path::PathBuf,
        cx: &mut Context<Self>,
    ) {
        let mut payload = json!({
            "workspaceId": self.workspace(cx),
            "id": vault.id,
            "format": "env",
            "path": path.to_string_lossy(),
        });
        if let Some(passphrase) = passphrase {
            payload["passphrase"] = json!(passphrase);
        }
        let client = self.model.read(cx).client().clone();
        call(&client, cx, "vault.export", payload, move |this, outcome, cx| {
            if let Some(message) = failure(&outcome) {
                this.report(t("vaults.error_export"), message, cx);
                return;
            }
            let written = outcome.ok().and_then(|v| v.get("path").and_then(Value::as_str).map(str::to_owned));
            let path = written.unwrap_or_else(|| path.to_string_lossy().into_owned());
            this.notice(t_with("vaults.exported", &[("name", &vault.name), ("path", &path)]), cx);
        });
    }

    /// A local vault asks for its passphrase first; then the user picks where the file goes.
    fn export(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(vault) = self.vault(cx) else { return };
        let suggested = format!("{}.env", vault.name);
        if !vault.is_local() {
            choose_save_path(suggested, cx, move |this, path, cx| this.export_to(vault, None, path, cx));
            return;
        }
        prompt(
            cx.weak_entity(),
            window,
            cx,
            t_with("vaults.export_title", &[("name", &vault.name)]),
            t("vaults.export_continue"),
            vec![PromptField::new(t("vaults.passphrase"), "").secret()],
            move |_, values, _, cx| {
                let (vault, passphrase) = (vault.clone(), values[0].clone());
                choose_save_path(suggested.clone(), cx, move |this, path, cx| {
                    this.export_to(vault, Some(passphrase), path, cx)
                });
            },
        );
    }

    fn confirm_delete(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(vault) = self.vault(cx) else { return };
        let body = if vault.is_local() { t("vaults.delete_body") } else { t("vaults.delete_linked_body") };
        confirm_danger(
            cx.weak_entity(),
            window,
            cx,
            t_with("vaults.delete_title", &[("name", &vault.name)]),
            body,
            t("vaults.delete"),
            move |this, _, cx| {
                let payload = json!({ "workspaceId": this.workspace(cx), "id": vault.id });
                let client = this.model.read(cx).client().clone();
                call(&client, cx, "vault.delete", payload, move |this, outcome, cx| {
                    if let Some(message) = failure(&outcome) {
                        this.report(t("vaults.error_delete"), message, cx);
                    }
                    // The list refreshes itself on the engine's `vault.changed`.
                });
            },
        );
    }

    /// What the footer asks for: only Delete means anything for an old vault.
    pub fn entity_action(&mut self, action: EntityAction, window: &mut Window, cx: &mut Context<Self>) {
        if action == EntityAction::Delete {
            self.confirm_delete(window, cx);
        }
    }

    /// Where the vault's data is kept, as one short phrase.
    fn kept_in(vault: &VaultInfo) -> String {
        if vault.is_local() {
            t("vaults.kept_here").to_owned()
        } else {
            t_with("vaults.kept_in", &[("provider", &vault.provider_label)])
        }
    }

    fn render_list(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().clone();
        let vaults = self.model.read(cx).vaults().to_vec();
        list_rows("vault-list").children(vaults.into_iter().map(|vault| {
            let id = vault.id.clone();
            ListItem::new(gpui_kit::ElementId::Name(format!("vault-{}", vault.id).into()))
                .selected(self.selected.as_deref() == Some(vault.id.as_str()))
                .px_2()
                .py_1()
                .text_sm()
                .child(
                    v_flex().min_w_0().child(div().overflow_hidden().text_ellipsis().child(vault.name.clone())).child(
                        div()
                            .text_xs()
                            .text_color(theme.muted_foreground)
                            .overflow_hidden()
                            .text_ellipsis()
                            .child(Self::kept_in(&vault)),
                    ),
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.selected = Some(id.clone());
                    cx.notify();
                }))
        }))
    }

    /// One line of the detail: a label and a value.
    fn fact(label: &'static str, value: String, cx: &mut Context<Self>) -> gpui_kit::AnyElement {
        let theme = cx.theme().clone();
        h_flex()
            .gap_2()
            .px_4()
            .py_1()
            .text_sm()
            .child(div().w_32().flex_none().text_color(theme.muted_foreground).child(label))
            .child(div().flex_1().min_w_0().overflow_hidden().text_ellipsis().child(value))
            .into_any_element()
    }

    fn render_detail(&self, cx: &mut Context<Self>) -> gpui_kit::AnyElement {
        let Some(vault) = self.vault(cx) else {
            return page::empty(t("vaults.no_vault"), t("vaults.no_vault_body"));
        };
        let theme = cx.theme().clone();
        let hint = if vault.is_local() {
            t("vaults.local_hint").to_owned()
        } else {
            t_with("vaults.linked_hint", &[("provider", &vault.provider_label)])
        };
        let export_label = if vault.is_local() { t("vaults.export") } else { t("vaults.export_source") };
        let toolbar = h_flex()
            .flex_none()
            .gap_2()
            .px_4()
            .py_2()
            .border_b_1()
            .border_color(theme.border)
            .child(div().flex_1().min_w_0().text_sm().text_color(theme.muted_foreground).child(hint))
            .child(
                Button::new("export-vault")
                    .primary()
                    .small()
                    .label(export_label)
                    .on_click(cx.listener(|this, _, window, cx| this.export(window, cx))),
            )
            .child(
                Button::new("delete-vault")
                    .ghost()
                    .small()
                    .label(t("vaults.delete"))
                    .on_click(cx.listener(|this, _, window, cx| this.confirm_delete(window, cx))),
            );
        let names = if vault.secrets.is_empty() { t("vaults.no_secrets").to_owned() } else { vault.secrets.join(", ") };
        let mut facts = vec![
            Self::fact(t("vaults.kind"), Self::kept_in(&vault), cx),
            Self::fact(t("vaults.secrets"), names, cx),
            Self::fact(t("vaults.file"), vault.path.clone(), cx),
        ];
        for (key, value) in &vault.settings {
            facts.push(Self::fact(t("vaults.source"), format!("{key} = {value}"), cx));
        }
        v_flex()
            .size_full()
            .child(toolbar)
            .child(v_flex().id("vault-facts").py_2().flex_1().min_h_0().overflow_y_scroll().children(facts))
            .into_any_element()
    }
}

impl Render for VaultsScreen {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let header = page::header_tagged(
            t("vaults.title"),
            Some(Tag::warning().small().child(t("vaults.removed_tag"))),
            t("vaults.description"),
            div(),
            cx,
        );
        let list = self.render_list(cx).into_any_element();
        let detail = self.render_detail(cx);
        let removed =
            div().id("vaults-removed").test_support().flex_none().px_4().py_2().child(
                Alert::warning("vaults-removed-alert", t("vaults.removed_body")).title(t("vaults.removed_title")),
            );
        let body = v_flex().size_full().child(removed).child(div().flex_1().min_h_0().child(master_detail(
            Some(list),
            detail,
            cx,
        )));
        page::screen(header, body, cx)
    }
}
