use js_sys::{Array, Function, Object, Promise, Reflect, Uint8Array};
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;

pub fn get(target: &JsValue, key: &str) -> Option<JsValue> {
    Reflect::get(target, &key.into()).ok().filter(|v| !v.is_undefined() && !v.is_null())
}

pub fn path(target: &JsValue, keys: &[&str]) -> Option<JsValue> {
    keys.iter().try_fold(target.clone(), |v, k| get(&v, k))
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

pub async fn call(target: &JsValue, method: &str, arg: &JsValue) -> Option<JsValue> {
    let f: Function = get(target, method)?.dyn_into().ok()?;
    let promise: Promise = f.call1(target, arg).ok()?.dyn_into().ok()?;
    JsFuture::from(promise).await.ok().filter(|v| !v.is_null() && !v.is_undefined())
}
