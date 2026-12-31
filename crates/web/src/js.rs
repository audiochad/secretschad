use js_sys::{Function, Promise, Reflect, Uint8Array};
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;

pub fn get(target: &JsValue, key: &str) -> Option<JsValue> {
    Reflect::get(target, &key.into()).ok().filter(|v| !v.is_undefined() && !v.is_null())
}

pub fn path(target: &JsValue, keys: &[&str]) -> Option<JsValue> {
    keys.iter().try_fold(target.clone(), |v, k| get(&v, k))
}

pub fn global(keys: &[&str]) -> Option<JsValue> {
    path(&js_sys::global(), keys)
}

pub fn buffer(bytes: &[u8]) -> JsValue {
    Uint8Array::from(bytes).into()
}

pub fn bytes(value: &JsValue) -> Vec<u8> {
    Uint8Array::new(value).to_vec()
}

/// Calls a method that returns a promise, now. The caller awaits the promise later.
pub fn start(target: &JsValue, method: &str, arg: &JsValue) -> Result<JsFuture, JsValue> {
    let missing = || JsValue::UNDEFINED;
    let f: Function = get(target, method).and_then(|f| f.dyn_into().ok()).ok_or_else(missing)?;
    let promise: Promise = f.call1(target, arg)?.dyn_into().map_err(|_| missing())?;
    Ok(JsFuture::from(promise))
}

pub async fn call(target: &JsValue, method: &str, arg: &JsValue) -> Result<JsValue, JsValue> {
    start(target, method, arg)?.await
}
