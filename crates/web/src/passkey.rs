use js_sys::global;
use secrets_api::RegistrationOptionsDto;
use secrets_client::accounts::{CreatedPasskey, SignedPasskey};
use wasm_bindgen::JsValue;
use zeroize::Zeroizing;

use crate::js::{array, buffer, bytes, call, get, object, path};

fn credentials() -> Option<JsValue> {
    path(&global(), &["navigator", "credentials"])
}

fn prf_extension(salt: &[u8; 32]) -> JsValue {
    object(&[("prf", object(&[("eval", object(&[("first", buffer(salt))]))]))])
}

fn prf_output(credential: &JsValue) -> Option<Zeroizing<[u8; 32]>> {
    let f: js_sys::Function = wasm_bindgen::JsCast::dyn_into(get(credential, "getClientExtensionResults")?).ok()?;
    let results = f.call0(credential).ok()?;
    let first = path(&results, &["prf", "results", "first"])?;
    let raw = Zeroizing::new(bytes(&first));
    <[u8; 32]>::try_from(raw.as_slice()).ok().map(Zeroizing::new)
}

pub async fn create(options: &RegistrationOptionsDto, salt: &[u8; 32]) -> Option<CreatedPasskey> {
    let params: Vec<JsValue> = options
        .pub_key_cred_params
        .iter()
        .map(|alg| object(&[("type", "public-key".into()), ("alg", i32::try_from(*alg).unwrap_or_default().into())]))
        .collect();
    let public_key = object(&[
        ("challenge", buffer(&options.challenge)),
        ("rp", object(&[("id", options.rp_id.as_str().into()), ("name", options.rp_id.as_str().into())])),
        (
            "user",
            object(&[
                ("id", buffer(options.user_id.as_bytes())),
                ("name", options.user_name.as_str().into()),
                ("displayName", options.display_name.as_str().into()),
            ]),
        ),
        ("pubKeyCredParams", array(&params)),
        ("attestation", "none".into()),
        (
            "authenticatorSelection",
            object(&[
                ("residentKey", "required".into()),
                ("requireResidentKey", true.into()),
                ("userVerification", "required".into()),
            ]),
        ),
        ("extensions", prf_extension(salt)),
    ]);
    let credential = call(&credentials()?, "create", &object(&[("publicKey", public_key)])).await?;
    let id = bytes(&get(&credential, "rawId")?);
    let client_data_json = bytes(&path(&credential, &["response", "clientDataJSON"])?);
    let attestation_object = bytes(&path(&credential, &["response", "attestationObject"])?);
    let prf = match prf_output(&credential) {
        Some(prf) => prf,
        None => evaluate(&options.rp_id, &id, salt).await?,
    };
    Some(CreatedPasskey { id, client_data_json, attestation_object, prf })
}

async fn request(public_key: &[(&str, JsValue)]) -> Option<JsValue> {
    call(&credentials()?, "get", &object(&[("publicKey", object(public_key))])).await
}

pub async fn sign(challenge: &[u8; 32]) -> Option<SignedPasskey> {
    let credential = request(&[("challenge", buffer(challenge)), ("userVerification", "required".into())]).await?;
    let response = get(&credential, "response")?;
    Some(SignedPasskey {
        id: bytes(&get(&credential, "rawId")?),
        user_handle: bytes(&get(&response, "userHandle")?),
        client_data_json: bytes(&get(&response, "clientDataJSON")?),
        authenticator_data: bytes(&get(&response, "authenticatorData")?),
        signature: bytes(&get(&response, "signature")?),
    })
}

pub async fn evaluate(rp_id: &str, id: &[u8], salt: &[u8; 32]) -> Option<Zeroizing<[u8; 32]>> {
    let mut challenge = [0; 32];
    getrandom::fill(&mut challenge).ok()?;
    let allowed = object(&[("type", "public-key".into()), ("id", buffer(id))]);
    let credential = request(&[
        ("challenge", buffer(&challenge)),
        ("rpId", rp_id.into()),
        ("userVerification", "required".into()),
        ("allowCredentials", array(&[allowed])),
        ("extensions", prf_extension(salt)),
    ])
    .await?;
    prf_output(&credential)
}
