use js_sys::{Array, Function, Object, Promise, Reflect, Uint8Array};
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

pub fn object(entries: &[(&str, JsValue)]) -> JsValue {
    let o = Object::new();
    for (k, v) in entries {
        Reflect::set(&o, &(*k).into(), v).ok();
    }
    o.into()
}

pub fn array(items: &[JsValue]) -> JsValue {
    items.iter().collect::<Array>().into()
}

pub fn buffer(bytes: &[u8]) -> JsValue {
    Uint8Array::from(bytes).into()
}

pub fn bytes(value: &JsValue) -> Vec<u8> {
    Uint8Array::new(value).to_vec()
}

pub fn error_name(error: &JsValue) -> String {
    get(error, "name").and_then(|n| n.as_string()).unwrap_or_default()
}

pub async fn call(target: &JsValue, method: &str, arg: &JsValue) -> Result<JsValue, JsValue> {
    let missing = || JsValue::UNDEFINED;
    let f: Function = get(target, method).and_then(|f| f.dyn_into().ok()).ok_or_else(missing)?;
    let promise: Promise = f.call1(target, arg)?.dyn_into().map_err(|_| missing())?;
    JsFuture::from(promise).await
}
