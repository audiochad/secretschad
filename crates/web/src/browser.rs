use std::time::Duration;

use js_sys::JsString;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use wasm_bindgen::{JsCast, JsValue};
use web_sys::{HtmlDocument, HtmlTextAreaElement};
use zeroize::Zeroizing;

use crate::js::{buffer, bytes, call, get, global, start};

pub fn location() -> Option<(String, String, String)> {
    let l = web_sys::window()?.location();
    Some((l.origin().ok()?, l.pathname().ok()?, l.search().ok()?))
}

pub fn hash() -> String {
    web_sys::window().and_then(|w| w.location().hash().ok()).unwrap_or_default()
}

pub fn go(hash: &str) {
    if let Some(w) = web_sys::window() {
        w.location().set_hash(hash).ok();
    }
}

pub fn query(search: &str, key: &str) -> String {
    let pairs = search.trim_start_matches('?').split('&').filter_map(|p| p.split_once('='));
    pairs.filter(|(k, _)| *k == key).map(|(_, v)| v.to_owned()).next().unwrap_or_default()
}

fn storage(method: &str, args: &[&JsValue]) -> Option<JsValue> {
    let store = global(&["localStorage"])?;
    let f: js_sys::Function = crate::js::get(&store, method)?.dyn_into().ok()?;
    let args: js_sys::Array = args.iter().copied().collect();
    f.apply(&store, &args).ok()
}

pub fn read_local<T: DeserializeOwned>(key: &str) -> Option<T> {
    let text: String = storage("getItem", &[&key.into()])?.dyn_into::<JsString>().ok()?.into();
    serde_json::from_str(&text).ok()
}

pub fn write_local<T: Serialize>(key: &str, value: &T) {
    if let Ok(text) = serde_json::to_string(value) {
        storage("setItem", &[&key.into(), &text.into()]);
    }
}

#[derive(Serialize, Deserialize)]
pub struct Stored {
    pub issuer: String,
    /// Where the account API is.
    pub mount: String,
    pub token: String,
    pub expires: u64,
    pub started: u64,
    pub email: Option<String>,
    pub name: String,
    pub user: secrets_core::id::Id<secrets_core::id::User>,
    #[serde(with = "secrets_core::serde_b64::array")]
    pub identity: [u8; 64],
    #[serde(with = "secrets_core::serde_b64::array")]
    pub key: [u8; 32],
}

impl Drop for Stored {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.identity);
        zeroize::Zeroize::zeroize(&mut self.key);
        zeroize::Zeroize::zeroize(&mut self.token);
    }
}

async fn vault(method: &str, arg: &JsValue) -> Option<JsValue> {
    call(&global(&["vault"])?, method, arg).await.ok().filter(|v| !v.is_null() && !v.is_undefined())
}

pub async fn save(stored: &Stored) {
    if let Ok(text) = serde_json::to_vec(stored).map(zeroize::Zeroizing::new) {
        vault("save", &buffer(&text)).await;
    }
}

pub async fn load() -> Option<Stored> {
    let text = zeroize::Zeroizing::new(bytes(&vault("load", &JsValue::UNDEFINED).await?));
    serde_json::from_slice(&text).ok()
}

pub async fn clear() {
    vault("clear", &JsValue::UNDEFINED).await;
}

/// Copies `text` to the clipboard. Call it in the click handler and await the result later: Safari and mobile
/// browsers allow a clipboard write only while the click runs, so the write starts before this returns.
pub fn copy(text: &str) -> impl Future<Output = bool> + 'static {
    let started = global(&["navigator", "clipboard"]).and_then(|c| start(&c, "writeText", &text.into()).ok());
    let selected = started.is_none().then(|| copy_selected(text));
    let text = Zeroizing::new(text.to_owned());
    async move {
        match (started, selected) {
            (_, Some(copied)) => copied,
            (Some(write), None) => write.await.is_ok() || copy_selected(&text),
            (None, None) => false,
        }
    }
}

/// The older way to copy, for a browser without `navigator.clipboard` or one that refuses it: select the text in a
/// hidden text area and run the `copy` command.
fn copy_selected(text: &str) -> bool {
    let Some(doc) = web_sys::window().and_then(|w| w.document()) else { return false };
    let Some(body) = doc.body() else { return false };
    let made = doc.create_element("textarea").ok().and_then(|e| e.dyn_into::<HtmlTextAreaElement>().ok());
    let Some(area) = made else { return false };
    area.set_value(text);
    area.set_read_only(true);
    // 16px keeps iOS from zooming in on the text area.
    area.set_attribute("style", "position:fixed;top:0;left:0;width:1px;height:1px;opacity:0;font-size:16px").ok();
    if body.append_child(&area).is_err() {
        return false;
    }
    area.select();
    area.set_selection_range(0, u32::try_from(text.encode_utf16().count()).unwrap_or(u32::MAX)).ok();
    let copied = doc.dyn_ref::<HtmlDocument>().and_then(|d| d.exec_command("copy").ok()).unwrap_or(false);
    area.set_value("");
    area.remove();
    copied
}

/// Empties the clipboard where that needs no click and asks nothing: the page holds the `clipboard-write`
/// permission and has the focus (Chromium). Safari and Firefox refuse a write without a click, so it does nothing
/// there.
pub async fn clear_clipboard() {
    let (Some(permissions), Some(clipboard)) =
        (global(&["navigator", "permissions"]), global(&["navigator", "clipboard"]))
    else {
        return;
    };
    let query = js_sys::Object::new();
    if js_sys::Reflect::set(&query, &"name".into(), &"clipboard-write".into()).is_err() {
        return;
    }
    let Ok(status) = call(&permissions, "query", &query).await else { return };
    let granted = get(&status, "state").and_then(|s| s.as_string()).is_some_and(|s| s == "granted");
    let focused = web_sys::window().and_then(|w| w.document()).is_some_and(|d| d.has_focus().unwrap_or(false));
    if granted && focused {
        call(&clipboard, "writeText", &"".into()).await.ok();
    }
}

pub fn local_time(seconds: u64) -> String {
    let date = js_sys::Date::new(&JsValue::from_f64(Duration::from_secs(seconds).as_secs_f64() * 1000.0));
    date.to_locale_string("default", &JsValue::UNDEFINED).into()
}

pub fn local_time_of(text: &str) -> String {
    let date = js_sys::Date::new(&text.into());
    date.to_locale_string("default", &JsValue::UNDEFINED).into()
}
