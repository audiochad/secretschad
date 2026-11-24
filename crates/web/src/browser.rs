use std::time::Duration;

use js_sys::JsString;
use secrets_core::encoding::{b64_decode_array, b64_encode};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use wasm_bindgen::{JsCast, JsValue};

use crate::js::{buffer, bytes, call, global};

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

const SALT: &str = "prf_salt";

pub fn known_salt() -> Option<[u8; 32]> {
    read_local::<String>(SALT).and_then(|s| b64_decode_array(&s).ok())
}

pub fn remember_salt(salt: &[u8; 32]) {
    write_local(SALT, &b64_encode(salt));
}

#[derive(Serialize, Deserialize)]
pub struct Stored {
    pub issuer: String,
    pub token: String,
    pub expires: u64,
    pub started: u64,
    pub handle: String,
    pub user: secrets_core::id::Id<secrets_core::id::User>,
    #[serde(with = "secrets_core::serde_b64")]
    pub credential_id: Vec<u8>,
    #[serde(with = "secrets_core::serde_b64::array")]
    pub prf_salt: [u8; 32],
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

pub async fn copy(text: &str) -> bool {
    match global(&["navigator", "clipboard"]) {
        Some(clipboard) => call(&clipboard, "writeText", &text.into()).await.is_ok(),
        None => false,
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
