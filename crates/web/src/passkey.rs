use secrets_api::RegistrationOptionsDto;
use secrets_client::Error;
use secrets_client::accounts::{CreatedPasskey, SignedPasskey};
use wasm_bindgen::JsValue;
use zeroize::Zeroizing;

use crate::js::{array, buffer, bytes, call, error_name, get, global, object, path};

pub type Prf = Zeroizing<[u8; 32]>;

const FAILED: Error = Error::Invalid("This browser could not use the passkey.");
pub const NO_PRF: Error = Error::Invalid(
    "This passkey cannot unlock your key: the browser or the password manager does not support the PRF extension.",
);

fn explain(error: &JsValue) -> Error {
    match error_name(error).as_str() {
        "NotAllowedError" | "AbortError" => {
            Error::Invalid("The passkey was cancelled, or the time ran out. Try again.")
        }
        "InvalidStateError" => Error::Invalid("This passkey provider already has a passkey for your account."),
        "SecurityError" => Error::Invalid("The browser refused the passkey for this address."),
        _ => FAILED,
    }
}

fn prf_extension(salt: &[u8; 32]) -> JsValue {
    object(&[("prf", object(&[("eval", object(&[("first", buffer(salt))]))]))])
}

fn prf_output(credential: &JsValue) -> Option<Prf> {
    let f: js_sys::Function = wasm_bindgen::JsCast::dyn_into(get(credential, "getClientExtensionResults")?).ok()?;
    let results = f.call0(credential).ok()?;
    let first = path(&results, &["prf", "results", "first"])?;
    let raw = Zeroizing::new(bytes(&first));
    <[u8; 32]>::try_from(raw.as_slice()).ok().map(Zeroizing::new)
}

fn descriptor(id: &[u8]) -> JsValue {
    object(&[("type", "public-key".into()), ("id", buffer(id))])
}

async fn ask(method: &str, public_key: JsValue) -> Result<JsValue, Error> {
    let credentials = global(&["navigator", "credentials"]).ok_or(FAILED)?;
    let found = call(&credentials, method, &object(&[("publicKey", public_key)])).await;
    found.map_err(|e| explain(&e)).and_then(|v| if v.is_null() || v.is_undefined() { Err(FAILED) } else { Ok(v) })
}

pub struct Made {
    id: Vec<u8>,
    client_data_json: Vec<u8>,
    attestation_object: Vec<u8>,
    pub prf: Option<Prf>,
}

impl Made {
    pub fn id(&self) -> &[u8] {
        &self.id
    }

    pub fn finish(self, prf: Prf) -> CreatedPasskey {
        CreatedPasskey {
            id: self.id,
            client_data_json: self.client_data_json,
            attestation_object: self.attestation_object,
            prf,
        }
    }
}

fn made(credential: &JsValue) -> Option<Made> {
    Some(Made {
        id: bytes(&get(credential, "rawId")?),
        client_data_json: bytes(&path(credential, &["response", "clientDataJSON"])?),
        attestation_object: bytes(&path(credential, &["response", "attestationObject"])?),
        prf: prf_output(credential),
    })
}

pub async fn create(options: &RegistrationOptionsDto, salt: &[u8; 32], known: &[Vec<u8>]) -> Result<Made, Error> {
    let params: Vec<JsValue> = options
        .pub_key_cred_params
        .iter()
        .map(|alg| object(&[("type", "public-key".into()), ("alg", i32::try_from(*alg).unwrap_or_default().into())]))
        .collect();
    let exclude: Vec<JsValue> = known.iter().map(|id| descriptor(id)).collect();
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
        ("excludeCredentials", array(&exclude)),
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
    made(&ask("create", public_key).await?).ok_or(FAILED)
}

async fn assert(challenge: &[u8; 32], salt: Option<&[u8; 32]>, only: Option<&[u8]>) -> Result<JsValue, Error> {
    let mut options = vec![("challenge", buffer(challenge)), ("userVerification", "required".into())];
    if let Some(salt) = salt {
        options.push(("extensions", prf_extension(salt)));
    }
    if let Some(id) = only {
        options.push(("allowCredentials", array(&[descriptor(id)])));
    }
    ask("get", object(&options)).await
}

fn signed(credential: &JsValue) -> Option<SignedPasskey> {
    let response = get(credential, "response")?;
    Some(SignedPasskey {
        id: bytes(&get(credential, "rawId")?),
        user_handle: bytes(&get(&response, "userHandle")?),
        client_data_json: bytes(&get(&response, "clientDataJSON")?),
        authenticator_data: bytes(&get(&response, "authenticatorData")?),
        signature: bytes(&get(&response, "signature")?),
    })
}

pub async fn sign(
    challenge: &[u8; 32],
    salt: Option<&[u8; 32]>,
    only: Option<&[u8]>,
) -> Result<(SignedPasskey, Option<Prf>), Error> {
    let credential = assert(challenge, salt, only).await?;
    Ok((signed(&credential).ok_or(FAILED)?, prf_output(&credential)))
}

pub async fn evaluate(id: &[u8], salt: &[u8; 32]) -> Result<Prf, Error> {
    let mut challenge = [0; 32];
    getrandom::fill(&mut challenge).map_err(|_| FAILED)?;
    prf_output(&assert(&challenge, Some(salt), Some(id)).await?).ok_or(NO_PRF)
}
