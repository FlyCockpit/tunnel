//! The service credentials panel on the Users page.

use leptos::prelude::*;
use serde::Deserialize;
use serde_json::json;

use crate::api;
use crate::session::{self, CredentialIssue};
use crate::ui::{CodeField, Copy, ErrorBox, field_refused, focus_later, relative, run, run_code, value};

const ENDPOINT: &str = "/ui/api/services";
const AUTH_ID: &str = "service-auth";

#[derive(Deserialize)]
struct Service {
    id: String,
    name: String,
    max_tunnels: Option<u32>,
    last_used_at: Option<i64>,
    tunnels: u64,
}

#[derive(Clone)]
enum Action {
    Add,
    Rotate { id: String, name: String },
    Delete { id: String, name: String },
}

impl Action {
    fn label(&self) -> &'static str {
        match self {
            Self::Add => "Add service",
            Self::Rotate { .. } => "Rotate token",
            Self::Delete { .. } => "Delete service",
        }
    }
}

#[derive(Clone, Copy)]
enum Reauth {
    Code,
    Password,
}

#[component]
pub fn Services() -> impl IntoView {
    let list = RwSignal::new(None::<Vec<Service>>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let pending = RwSignal::new(None::<Action>);
    let c = crate::ctx();
    let issue = c.service_credential;
    let verified = RwSignal::new(None::<String>);
    let verifying = RwSignal::new(false);
    let verify = move |connection: String| {
        verifying.set(true);
        leptos::task::spawn_local(async move {
            let same_session = session::verify_credential_session().await;
            if issue.with_untracked(|state| matches!(state, CredentialIssue::Issued(current) if *current == connection))
            {
                verified.set(same_session.then_some(connection));
                verifying.set(false);
            }
        });
    };
    Effect::new(move |_| {
        verified.set(None);
        if let CredentialIssue::Issued(connection) = issue.get() {
            verify(connection);
        }
    });
    let session_token = move || {
        c.session.with_untracked(|s| {
            s.as_ref()
                .filter(|s| s.user.as_ref().is_some_and(crate::types::User::is_admin))
                .and_then(|s| s.csrf.clone())
        })
    };
    let unavailable =
        move || busy.get() || pending.get().is_some() || !issue.with(|state| matches!(state, CredentialIssue::Idle));
    let name = RwSignal::new(String::new());
    let quota = RwSignal::new(String::new());
    let unlimited = RwSignal::new(true);
    let reauth = RwSignal::new(None::<Reauth>);
    let code = RwSignal::new(String::new());
    let code_error = RwSignal::new(None::<String>);
    let load = move || async move {
        let response = api::get(ENDPOINT).await?;
        let services = serde_json::from_value(response["services"].clone()).map_err(api::unreadable)?;
        list.set(Some(services));
        Ok(())
    };
    run(error, busy, load());
    let choose = move |action| {
        error.set(None);
        code_error.set(None);
        reauth.set(None);
        code.set(String::new());
        pending.set(action);
    };
    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        let Some(action) = pending.get_untracked() else { return };
        let Some(session) = session_token() else { return };
        if busy.get_untracked() || !issue.with_untracked(|state| matches!(state, CredentialIssue::Idle)) {
            return;
        }
        issue.set(CredentialIssue::Pending);
        let mut body = json!({});
        if let Some(auth) = reauth.get_untracked() {
            let field = match auth {
                Reauth::Code => "code",
                Reauth::Password => "password",
            };
            body[field] = json!(code.get_untracked());
        }
        run_code(error, busy, code_error, AUTH_ID, async move {
            let response = match action {
                Action::Add => {
                    body["name"] = json!(name.get_untracked().trim());
                    body["max_tunnels"] =
                        json!((!unlimited.get_untracked()).then(|| quota.get_untracked().parse::<u32>().unwrap_or(0)));
                    api::post(ENDPOINT, &body).await.map(Some)
                }
                Action::Rotate { id, .. } => api::post(&format!("{ENDPOINT}/{id}/token"), &body).await.map(Some),
                Action::Delete { id, .. } => {
                    api::delete_with(&format!("{ENDPOINT}/{id}"), Some(&body)).await.map(|_| None)
                }
            };
            if session_token().as_deref() != Some(&session) {
                return Ok(());
            }
            issue.set(CredentialIssue::Idle);
            match response {
                Ok(v) => {
                    let connection = v
                        .map(|reply| {
                            reply["connection_string"]
                                .as_str()
                                .filter(|s| !s.is_empty())
                                .map(str::to_owned)
                                .ok_or_else(|| api::unreadable(()))
                        })
                        .transpose()?;
                    if let Some(connection) = connection {
                        issue.set(CredentialIssue::Issued(connection));
                    }
                    if busy.is_disposed() {
                        return Ok(());
                    }
                    choose(None);
                    name.set(String::new());
                    quota.set(String::new());
                    unlimited.set(true);
                    load().await
                }
                Err(e) if matches!(e.code.as_str(), "code_required" | "password_required") => {
                    reauth.set(Some(if e.code == "code_required" { Reauth::Code } else { Reauth::Password }));
                    code.set(String::new());
                    focus_later(busy, AUTH_ID.into());
                    Ok(())
                }
                Err(e) if field_refused(&e, "invalid_password", code_error, AUTH_ID) => Ok(()),
                Err(e) => Err(e),
            }
        });
    };

    view! {
        <section class="card stack">
            <div class="row card-head-actions">
                <h2 class="grow">"Service credentials"</h2>
                <button class="btn btn-outline btn-sm" type="button" disabled=unavailable
                    on:click=move |_| choose(Some(Action::Add))>"Add service"</button>
            </div>
            <p class="muted small">"API credentials for platforms that manage their own tunnels."</p>
            <ErrorBox error=error />
            {move || match issue.get() {
                CredentialIssue::Issued(connection) => {
                    let confirmed = verified.with(|value| value.as_ref() == Some(&connection));
                    Some(view! {
                    <div class="stack">
                        {if confirmed {
                            view! {
                                <p class="alert alert-warning" role="status">"Store this connection string now. It is shown only once."</p>
                                <Copy value=Signal::derive(move || connection.clone()) label="Service connection string" secret=true />
                            }.into_any()
                        } else {
                            view! {
                                <div><button class="btn btn-outline btn-sm" type="button" disabled=move || verifying.get()
                                    on:click=move |_| verify(connection.clone())>
                                    {move || if verifying.get() { "Verifying sign-in…" } else { "Verify sign-in to view credential" }}
                                </button></div>
                            }.into_any()
                        }}
                        <div><button class="btn btn-ghost btn-sm" type="button" disabled=move || busy.get()
                            on:click=move |_| {
                                issue.set(CredentialIssue::Idle);
                                run(error, busy, load());
                            }>"Dismiss"</button></div>
                    </div>
                    })
                }
                _ => None,
            }}
            {move || pending.get().map(|action| {
                let label = action.label();
                let deleting = matches!(&action, Action::Delete { .. });
                view! {
                    <form class="stack" on:submit=submit>
                        {match action {
                            Action::Add => view! {
                                <div class="field">
                                    <label for="service-name">"Name"</label>
                                    <input id="service-name" class="input" required maxlength="64"
                                        prop:value=move || name.get() on:input=move |ev| name.set(value(&ev)) />
                                </div>
                                <label class="row"><input type="checkbox" prop:checked=move || unlimited.get()
                                    on:change=move |ev| unlimited.set(event_target_checked(&ev)) />"Unlimited"</label>
                                <div class="field" hidden=move || unlimited.get()>
                                    <label for="service-quota">"Tunnel limit"</label>
                                    <input id="service-quota" class="input" type="number" min="1" max="10000" required
                                        disabled=move || unlimited.get() prop:value=move || quota.get()
                                        on:input=move |ev| quota.set(value(&ev)) />
                                </div>
                            }.into_any(),
                            Action::Rotate { name, .. } => view! { <p>{format!("Rotate the token for {name}? Its current token stops working immediately.")}</p> }.into_any(),
                            Action::Delete { name, .. } => view! { <p>{format!("Delete {name}? Its token stops working and its tunnels close.")}</p> }.into_any(),
                        }}
                        {move || reauth.get().map(|auth| {
                            let password = matches!(auth, Reauth::Password);
                            let label = if password { "Your password" } else { "Code from your authenticator app (or a recovery code)" };
                            view! { <CodeField id=AUTH_ID label=label value=code error=code_error password=password /> }
                        })}
                        <div class="row">
                            <button class=if deleting { "btn btn-destructive" } else { "btn" } type="submit" disabled=move || busy.get()>{label}</button>
                            <button class="btn btn-ghost" type="button" disabled=move || busy.get() on:click=move |_| choose(None)>"Cancel"</button>
                        </div>
                    </form>
                }
            })}
            {move || list.with(|rows| match rows {
                None => ().into_any(),
                Some(rows) if rows.is_empty() => view! { <p class="muted small">"No services."</p> }.into_any(),
                Some(rows) => view! {
                    <table class="table table-stack">
                        <thead><tr><th>"Name"</th><th>"Tunnels"</th><th>"Last used"</th><th><span class="sr-only">"Actions"</span></th></tr></thead>
                        <tbody>{rows.iter().map(|s| {
                            let (rotate_id, rotate) = (s.id.clone(), s.name.clone());
                            let (delete_id, delete) = (s.id.clone(), s.name.clone());
                            let limit = s.max_tunnels.map_or_else(|| "Unlimited".into(), |n| n.to_string());
                            view! { <tr>
                                <td class="cell-main">{s.name.clone()}</td>
                                <td data-label="Tunnels">{format!("{} / {limit}", s.tunnels)}</td>
                                <td data-label="Last used">{s.last_used_at.map(relative).unwrap_or_else(|| "never".into())}</td>
                                <td class="actions">
                                    <button class="btn btn-outline btn-sm" aria-label=format!("Rotate token for {rotate}")
                                        disabled=unavailable
                                        on:click=move |_| choose(Some(Action::Rotate { id: rotate_id.clone(), name: rotate.clone() }))>"Rotate token"</button>
                                    <button class="btn btn-outline btn-sm" aria-label=format!("Delete {delete}")
                                        disabled=unavailable
                                        on:click=move |_| choose(Some(Action::Delete { id: delete_id.clone(), name: delete.clone() }))>"Delete"</button>
                                </td>
                            </tr> }
                        }).collect_view()}</tbody>
                    </table>
                }.into_any(),
            })}
        </section>
    }
}
