use std::rc::Rc;
use std::time::Duration;

use auth_chad_client::browser::WebDraws;
use leptos::attr::custom::custom_attribute;
use leptos::{ev, prelude::*};
use secrets_client::Version;
use secrets_core::generate::{Encoding, KeyFormat, Kind, Options, generate};
use secrets_core::id::{Env, Id, Secret as SecretKind};
use secrets_core::value::{SecretType, TypedValue, list_items, list_text, validate_value};

use super::{Due, Loaded, Page};
use crate::browser::{self, local_time_of};
use crate::login::Login;
use crate::ui::{Act, Confirm, Field};

const MASK: &str = "••••••••";
const HIDE: Duration = Duration::from_secs(30);

#[derive(Clone, PartialEq, Eq)]
struct Row {
    id: Id<SecretKind>,
    name: String,
    version: u64,
    kind: SecretType,
    note: String,
}

/// One item of the list editor. `quoted` is false for a number or a boolean that was not edited: it keeps its JSON
/// text. An edited item is a string.
#[derive(Clone, PartialEq, Eq)]
struct Item {
    key: u32,
    text: String,
    quoted: bool,
}

struct History {
    name: String,
    versions: Vec<Version>,
}

fn rows(d: &Loaded) -> Vec<Row> {
    let live = d.secrets.iter().filter(|s| s.value.is_some());
    live.map(|s| {
        let b = &s.record.body;
        Row {
            id: b.secret_id,
            name: s.name.to_string(),
            version: b.version,
            kind: s.kind,
            note: format!("v{} · {} · {}", b.version, d.writer(&b.writer), local_time_of(&b.created_at)),
        }
    })
    .collect()
}

fn value(d: &Loaded, id: &Id<SecretKind>) -> Option<String> {
    d.secret(id)?.value.as_ref().map(|v| v.to_string())
}

fn copy(text: Option<String>, done: impl FnOnce(bool) + 'static) {
    let Some(text) = text else { return };
    leptos::task::spawn_local(async move {
        let ok = browser::copy(&text).await;
        done(ok);
        if ok {
            set_timeout(
                || {
                    leptos::task::spawn_local(async {
                        browser::copy("").await;
                    });
                },
                HIDE,
            );
        }
    });
}

#[derive(Clone, Copy)]
struct Panel {
    page: Page,
    revealed: RwSignal<Option<(Id<SecretKind>, u64)>>,
    turn: StoredValue<u32>,
    editing: RwSignal<Option<bool>>,
    name: RwSignal<String>,
    text: RwSignal<String>,
    kind: RwSignal<SecretType>,
    items: RwSignal<Vec<Item>>,
    next: StoredValue<u32>,
    invalid: RwSignal<String>,
    public: RwSignal<Option<String>>,
    history: RwSignal<Option<Rc<History>>, LocalStorage>,
}

impl Panel {
    fn new(page: Page) -> Self {
        Self {
            page,
            revealed: RwSignal::new(None),
            turn: StoredValue::new(0),
            editing: RwSignal::new(None),
            name: RwSignal::new(String::new()),
            text: RwSignal::new(String::new()),
            kind: RwSignal::new(SecretType::String),
            items: RwSignal::new(Vec::new()),
            next: StoredValue::new(0),
            invalid: RwSignal::new(String::new()),
            public: RwSignal::new(None),
            history: RwSignal::new_local(None),
        }
    }

    fn close(self) {
        self.editing.set(None);
        self.text.set(String::new());
        self.name.set(String::new());
        self.kind.set(SecretType::String);
        self.items.set(Vec::new());
        self.invalid.set(String::new());
        self.public.set(None);
    }

    fn item(self, text: String, quoted: bool) -> Item {
        let key = self.next.try_update_value(|n| {
            *n += 1;
            *n
        });
        Item { key: key.unwrap_or_default(), text, quoted }
    }

    fn add_item(self) {
        let item = self.item(String::new(), true);
        self.items.update(|list| list.push(item));
    }

    /// A list's items from its text, or else one item per non-empty line.
    fn fill_items(self, text: &str) {
        let items = match list_items(text) {
            Ok(parsed) => parsed.into_iter().map(|i| self.item(i.text.to_string(), i.quoted)).collect(),
            Err(_) => text.lines().filter(|l| !l.is_empty()).map(|l| self.item(l.to_owned(), true)).collect(),
        };
        self.items.set(items);
    }

    fn list(self) -> String {
        self.items.with_untracked(|items| list_text(items.iter().map(|i| (i.text.as_str(), i.quoted))).to_string())
    }

    fn pick(self, kind: SecretType) {
        let was = self.kind.get_untracked();
        if was == kind {
            return;
        }
        if was == SecretType::List {
            self.text.set(self.list());
        }
        if kind == SecretType::List {
            self.fill_items(&self.text.get_untracked());
        }
        self.public.set(None);
        self.invalid.set(String::new());
        self.kind.set(kind);
    }

    fn hide(self) {
        self.revealed.try_set(None);
    }

    fn shown(self, row: &Row) -> bool {
        self.revealed.get() == Some((row.id, row.version))
    }

    fn reveal(self, row: &Row) {
        let target = Some((row.id, row.version));
        if self.revealed.get_untracked() == target {
            return self.hide();
        }
        self.revealed.set(target);
        let mine = self.turn.try_update_value(|t| {
            *t += 1;
            *t
        });
        let late = move || {
            if self.turn.try_get_value() == mine {
                self.hide();
            }
        };
        set_timeout(late, HIDE);
    }

    fn save(self) {
        let kind = self.kind.get_untracked();
        let text = if kind == SecretType::List { self.list() } else { self.text.get_untracked() };
        if let Err(e) = validate_value(TypedValue::new(kind, &text)) {
            self.invalid.set(e.to_string());
            return;
        }
        self.invalid.set(String::new());
        let (name, public) = (self.name.get_untracked(), self.public.get_untracked());
        self.page.change(
            async move |l: &mut Login, d: &Loaded| {
                let Some(env) = &d.env else { return Ok(()) };
                let name = name.trim();
                let public_name = format!("{name}_PUBLIC");
                let mut changes = vec![(name, Some(TypedValue::new(kind, &text)))];
                changes.extend(public.as_deref().map(|p| (public_name.as_str(), Some(TypedValue::string(p)))));
                l.api.set(&d.ws, &l.identity, env, &d.secrets, &changes).await
            },
            move || {
                self.close();
                self.history.set(None);
            },
        );
    }

    fn remove(self, name: String) {
        self.page.change(
            async move |l: &mut Login, d: &Loaded| {
                let Some(env) = &d.env else { return Ok(()) };
                l.api.set(&d.ws, &l.identity, env, &d.secrets, &[(&name, None)]).await
            },
            move || self.history.set(None),
        );
    }

    fn open_history(self, id: Id<SecretKind>) {
        let Some(d) = self.page.now() else { return };
        self.page.ctx.run(
            async move |l: &mut Login| {
                let (Some(env), Some(s)) = (&d.env, d.secret(&id)) else {
                    return Err(secrets_client::Error::NotFound("secret"));
                };
                let versions = l.api.history(&d.ws, env, &id, &s.record).await?;
                Ok(History { name: s.name.to_string(), versions })
            },
            move |h| self.history.set(Some(Rc::new(h))),
        );
    }

    fn edit(self, row: &Row) {
        let text = self.page.now().and_then(|d| value(&d, &row.id)).unwrap_or_default();
        self.name.set(row.name.clone());
        self.kind.set(row.kind);
        if row.kind == SecretType::List {
            self.fill_items(&text);
        }
        self.text.set(text);
        self.invalid.set(String::new());
        self.public.set(None);
        self.editing.set(Some(false));
        self.hide();
    }

    fn switch(self, env: Id<Env>) {
        self.close();
        self.history.set(None);
        self.hide();
        self.page.show(Some(env));
    }
}

#[component]
pub fn Secrets(page: Page) -> impl IntoView {
    let panel = Panel::new(page);
    let blur = window_event_listener(ev::blur, move |_| panel.hide());
    on_cleanup(move || blur.remove());
    let envs = move || {
        page.with(|d| d.envs().map(|e| (e.id, e.name.clone(), d.due(&e.id))).collect::<Vec<_>>()).unwrap_or_default()
    };
    let current = move || page.with(|d| d.env).flatten();
    let asked = StoredValue::new(crate::route::requested(&crate::browser::hash()));
    Effect::new(move |_| {
        let Some((env, names)) = asked.get_value() else { return };
        match current() {
            Some(now) if now == env => {
                let set = page.with(|d| rows(d).into_iter().map(|r| r.name).collect::<Vec<_>>()).unwrap_or_default();
                let next = names.into_iter().find(|n| !set.contains(n));
                if panel.editing.get_untracked().is_none()
                    && let Some(name) = next
                {
                    panel.name.set(name);
                    panel.editing.set(Some(true));
                }
            }
            Some(_) => page.show(Some(env)),
            None => {}
        }
    });
    view! {
        <div class="envs" id="envs">
            <For each=envs key=|e| e.clone() let:e>
                <button
                    type="button"
                    class="small env"
                    aria-pressed=move || (current() == Some(e.0)).to_string()
                    on:click=move |_| panel.switch(e.0)
                >
                    {e.1.clone()}
                    {e.2.then_some(" !")}
                </button>
            </For>
        </div>
        {move || current().map(|env| view! { <Due page env /> })}
        <Show when=move || page.can_write() && panel.editing.get().is_none()>
            <Act id="add-secret" class="lime" label="Add a secret" on=move || panel.editing.set(Some(true)) />
        </Show>
        <Show when=move || panel.editing.get().is_some()><Editor panel /></Show>
        <Show when=move || page.with(|d| rows(d).is_empty()).unwrap_or(false)>
            <p class="soft">"No secrets in this environment yet."</p>
        </Show>
        <ul class="secrets" id="secrets">
            <For each=move || page.with(rows).unwrap_or_default() key=|r| (r.id, r.version) let:row>
                <SecretRow panel row />
            </For>
        </ul>
        {move || panel.history.get().map(|h| view! { <Versions page history=h close=move || panel.history.set(None) /> })}
    }
}

#[component]
fn Editor(panel: Panel) -> impl IntoView {
    let (name, text, editing) = (panel.name, panel.text, panel.editing);
    view! {
        <div class="panel">
            <Show when=move || editing.get() == Some(true)>
                <Field label="Name" id="secret-name" value=name hint="API_KEY" />
            </Show>
            <Show when=move || editing.get() == Some(false)>
                <h3>{move || name.get()}</h3>
            </Show>
            <label>
                "Type"
                <select
                    id="secret-type"
                    class="small"
                    prop:value=move || panel.kind.get().id()
                    on:change=move |e| panel.pick(SecretType::parse(&event_target_value(&e)).unwrap_or_default())
                >
                    {SecretType::ALL.map(|t| view! { <option value=t.id()>{t.label()}</option> }).collect_view()}
                </select>
            </label>
            <Show when=move || panel.kind.get() == SecretType::String><Generator panel /></Show>
            <Show when=move || panel.kind.get() == SecretType::List><Items panel /></Show>
            <label hidden=move || panel.kind.get() == SecretType::List>
                {move || if panel.kind.get() == SecretType::Json { "JSON value" } else { "Value" }}
                <textarea
                    id="secret-value"
                    rows="4"
                    autocomplete="off"
                    autocapitalize="none"
                    {..custom_attribute("autocorrect", "off")}
                    spellcheck="false"
                    prop:value=text
                    on:input=move |e| {
                        text.set(event_target_value(&e));
                        panel.public.set(None);
                    }
                ></textarea>
            </label>
            <p id="secret-invalid" class="warn" role="alert" hidden=move || panel.invalid.get().is_empty()>
                {move || panel.invalid.get()}
            </p>
            {move || {
                panel
                    .public
                    .get()
                    .map(|key| {
                        view! {
                            <div id="gen-public">
                                <p class="soft">"Public key, saved as " {move || format!("{}_PUBLIC", name.get().trim())}</p>
                                <code class="value shown">{key}</code>
                            </div>
                        }
                    })
            }}
            <div class="actions">
                <Act id="save-secret" label="Encrypt and save" on=move || panel.save() />
                <button type="button" class="plain" on:click=move |_| panel.close()>"Cancel"</button>
            </div>
        </div>
    }
}

#[component]
fn Items(panel: Panel) -> impl IntoView {
    let items = panel.items;
    let set = move |key: u32, text: String| {
        items.update(|list| {
            if let Some(i) = list.iter_mut().find(|i| i.key == key) {
                i.text = text;
                i.quoted = true;
            }
        });
    };
    let up = move |key: u32| {
        items.update(|list| {
            if let Some(at) = list.iter().position(|i| i.key == key).filter(|at| *at > 0) {
                list.swap(at, at - 1);
            }
        });
    };
    let remove = move |key: u32| items.update(|list| list.retain(|i| i.key != key));
    let keys = move || items.with(|list| list.iter().map(|i| i.key).collect::<Vec<_>>());
    let text_of = move |key: u32| items.with(|l| l.iter().find(|i| i.key == key).map_or_default(|i| i.text.clone()));
    view! {
        <div class="list-items" id="list-items">
            <span class="label">"Items"</span>
            <p class="soft" hidden=move || !items.get().is_empty()>"No items yet."</p>
            <For each=keys key=|k| *k let:id>
                <div class="list-item">
                    <input
                        class="list-text"
                        type="text"
                        aria-label="Item"
                        autocomplete="off"
                        autocapitalize="none"
                        {..custom_attribute("autocorrect", "off")}
                        spellcheck="false"
                        prop:value=move || text_of(id)
                        on:input=move |e| set(id, event_target_value(&e))
                    />
                    <button type="button" class="small plain up" aria-label="Move up" on:click=move |_| up(id)>"Up"</button>
                    <button type="button" class="small plain remove" on:click=move |_| remove(id)>"Remove"</button>
                </div>
            </For>
            <button type="button" id="add-item" class="small" on:click=move |_| panel.add_item()>"Add item"</button>
        </div>
    }
}

fn kind_options(common: bool) -> impl IntoView {
    Kind::ALL
        .into_iter()
        .filter(move |k| k.common() == common)
        .map(|k| view! { <option value=k.id()>{k.label()}</option> })
        .collect_view()
}

#[component]
fn Generator(panel: Panel) -> impl IntoView {
    let kind = RwSignal::new(Kind::Password);
    let url = RwSignal::new(String::new());
    let format = RwSignal::new(KeyFormat::Pem);
    let encoding = RwSignal::new(None::<Encoding>);
    let error = RwSignal::new(String::new());
    let make = move |_| {
        let (k, u) = (kind.get_untracked(), url.get_untracked());
        let options = Options {
            url: (k == Kind::Url).then_some(u.trim()),
            format: k.formats().then(|| format.get_untracked()),
            encoding: encoding.get_untracked().filter(|_| k.encodings()),
            length: None,
        };
        match generate(k, &options, &mut secrets_client::Rng(WebDraws)) {
            Ok(made) => {
                error.set(String::new());
                panel.text.set(made.value.to_string());
                panel.public.set(made.public);
            }
            Err(e) => error.set(e.to_string()),
        }
    };
    view! {
        <div class="generate">
            <label>
                "Generate"
                <select id="gen-kind" on:change=move |e| kind.set(Kind::parse(&event_target_value(&e)).unwrap_or(Kind::Password))>
                    <optgroup label="Common">{kind_options(true)}</optgroup>
                    <optgroup label="More">{kind_options(false)}</optgroup>
                </select>
            </label>
            <Show when=move || kind.get() == Kind::Url>
                <label>
                    "Connection string without a password"
                    <input
                        id="gen-url"
                        type="text"
                        placeholder="postgres://app@db.example.com:5432/app"
                        autocomplete="off"
                        autocapitalize="none"
                        spellcheck="false"
                        prop:value=url
                        on:input=move |e| url.set(event_target_value(&e))
                    />
                </label>
            </Show>
            <Show when=move || kind.get().formats()>
                <label>
                    "Format"
                    <select id="gen-format" on:change=move |e| format.set(KeyFormat::parse(&event_target_value(&e)).unwrap_or(KeyFormat::Pem))>
                        {KeyFormat::ALL.map(|f| view! { <option value=f.id()>{f.id().to_uppercase()}</option> }).collect_view()}
                    </select>
                </label>
            </Show>
            <Show when=move || kind.get().encodings()>
                <label>
                    "Encoding"
                    <select id="gen-encoding" on:change=move |e| encoding.set(Encoding::parse(&event_target_value(&e)))>
                        <option value="">"Default"</option>
                        {Encoding::ALL.map(|x| view! { <option value=x.id()>{x.id()}</option> }).collect_view()}
                    </select>
                </label>
            </Show>
            <button type="button" id="generate" class="small" on:click=make>"Generate"</button>
            <p class="warn" role="alert" hidden=move || error.get().is_empty()>{move || error.get()}</p>
        </div>
    }
}

#[component]
fn SecretRow(panel: Panel, row: Row) -> impl IntoView {
    let page = panel.page;
    let copied = RwSignal::new(false);
    let item = StoredValue::new(row);
    let shown = move || item.with_value(|r| panel.shown(r));
    let current = move || page.now().and_then(|d| item.with_value(|r| value(&d, &r.id)));
    let copy_value = move |_| {
        copy(current(), move |ok| {
            copied.try_set(ok);
        });
    };
    view! {
        <li>
            <div class="name">
                <strong>{item.with_value(|r| r.name.clone())}</strong>
                <span class="soft">
                    <span class="type">{item.with_value(|r| r.kind.label())}</span>
                    " · "
                    {item.with_value(|r| r.note.clone())}
                </span>
            </div>
            <code class="value" class:shown=shown>
                {move || if shown() { current().unwrap_or_default() } else { MASK.into() }}
            </code>
            <div class="actions">
                <button type="button" class="small plain reveal" on:click=move |_| item.with_value(|r| panel.reveal(r))>
                    {move || if shown() { "Hide" } else { "Reveal" }}
                </button>
                <button type="button" class="small plain copy" on:click=copy_value>
                    {move || if copied.get() { "Copied" } else { "Copy" }}
                </button>
                <Act class="small plain history" label="History" on=move || panel.open_history(item.with_value(|r| r.id)) />
                <Show when=move || page.can_write()>
                    <Act class="small plain edit" label="Edit" on=move || item.with_value(|r| panel.edit(r)) />
                    <Confirm
                        class="small coral delete"
                        label="Delete"
                        sure="Really delete?"
                        on=move || panel.remove(item.with_value(|r| r.name.clone()))
                    />
                </Show>
            </div>
        </li>
    }
}

#[component]
fn Versions<F: Fn() + Copy + Send + Sync + 'static>(page: Page, history: Rc<History>, close: F) -> impl IntoView {
    let shown = RwSignal::new(None::<u64>);
    let store = StoredValue::new_local(history);
    let restore = move |version: u64| {
        let history = store.get_value();
        page.change(
            async move |l: &mut Login, d: &Loaded| {
                let found = history.versions.iter().find(|v| v.record.body.version == version);
                let Some(env) = &d.env else { return Ok(()) };
                let Some((kind, text)) = found.and_then(|v| v.value.as_ref().map(|t| (v.kind, t))) else {
                    return Ok(());
                };
                let change = [(history.name.as_str(), Some(TypedValue::new(kind, text)))];
                l.api.set(&d.ws, &l.identity, env, &d.secrets, &change).await
            },
            close,
        );
    };
    let hide = move || {
        shown.try_set(None);
    };
    let blur = window_event_listener(ev::blur, move |_| hide());
    on_cleanup(move || blur.remove());
    let title = store.with_value(|h| h.name.clone());
    let last = store.with_value(|h| h.versions.len() as u64);
    let list = store.with_value(|h| {
        h.versions
            .iter()
            .rev()
            .map(|v| {
                let b = &v.record.body;
                let who = page.now().map_or_default(|d| d.writer(&b.writer));
                let state = match (b.deleted, v.readable) {
                    (true, _) => "deleted",
                    (false, false) => "from before you joined",
                    _ => "",
                };
                (
                    b.version,
                    format!("v{} · {who} · {}", b.version, local_time_of(&b.created_at)),
                    state,
                    v.value.is_some(),
                )
            })
            .collect::<Vec<_>>()
    });
    view! {
        <div class="panel" id="history">
            <div class="head">
                <h3>{title} " history"</h3>
                <button type="button" class="small plain" on:click=move |_| close()>"Close"</button>
            </div>
            <ul class="rows">
                {list
                    .into_iter()
                    .map(|(version, note, state, readable)| {
                        view! {
                            <li>
                                <span class="soft">{note}</span>
                                <code class="value">
                                    {move || {
                                        if !readable {
                                            state.to_owned()
                                        } else if shown.get() == Some(version) {
                                            store
                                                .with_value(|h| {
                                                    h.versions
                                                        .iter()
                                                        .find(|v| v.record.body.version == version)
                                                        .and_then(|v| v.value.as_ref().map(|t| t.to_string()))
                                                })
                                                .unwrap_or_default()
                                        } else {
                                            MASK.into()
                                        }
                                    }}
                                </code>
                                <span class="actions">
                                    {readable
                                        .then(|| {
                                            view! {
                                                <button
                                                    type="button"
                                                    class="small plain"
                                                    on:click=move |_| {
                                                        shown.update(|s| *s = if *s == Some(version) { None } else { Some(version) });
                                                        set_timeout(hide, HIDE);
                                                    }
                                                >
                                                    {move || if shown.get() == Some(version) { "Hide" } else { "Reveal" }}
                                                </button>
                                            }
                                        })}
                                    <Show when=move || readable && version != last && page.can_write()>
                                        <Confirm class="small plain restore" label="Restore" sure="Really restore?" on=move || restore(version) />
                                    </Show>
                                </span>
                            </li>
                        }
                    })
                    .collect_view()}
            </ul>
        </div>
    }
}
