use secrets_core::encoding::{aad, b64_encode};
use secrets_core::fingerprint::Fingerprint;
use secrets_core::id::{Id, Project};
use secrets_core::keys::{KeyPair, Purpose};
use serde_json::{Value, json};

pub type Builder = fn() -> Value;

pub const FILES: &[(&str, Builder)] = &[("encoding.json", encoding), ("signing.json", signing)];

fn seq<const N: usize>(start: u8) -> [u8; N] {
    core::array::from_fn(|i| start.wrapping_add(u8::try_from(i % 256).unwrap_or(0)))
}

pub fn encoding() -> Value {
    let aad_cases: Vec<Value> = [
        (&b"secrets/v1/test"[..], vec![]),
        (&b"secrets/v1/test"[..], vec![&b"prj_00000000000000000000000000"[..], &b""[..]]),
        (&b"secrets/v1/value"[..], vec![&b"a"[..], &7u64.to_be_bytes()[..], &2u32.to_be_bytes()[..]]),
    ]
    .iter()
    .map(|(domain, fields)| {
        json!({
            "domain": String::from_utf8_lossy(domain),
            "fields_b64": fields.iter().map(|f| b64_encode(f)).collect::<Vec<_>>(),
            "aad_b64": aad(domain, fields).map_or_default(|a| b64_encode(&a)),
        })
    })
    .collect();
    let id_cases: Vec<Value> = [[0u8; 16], [0xff; 16], seq::<16>(1)]
        .iter()
        .map(|b| json!({ "bytes_b64": b64_encode(b), "project_id": Id::<Project>::from_bytes(*b).encode().as_str() }))
        .collect();
    let fpr_cases: Vec<Value> = [([0u8; 32], [0u8; 32]), (seq::<32>(0), seq::<32>(32))]
        .iter()
        .map(|(s, e)| {
            let f = Fingerprint::of(s, e);
            json!({
                "sig_pub_b64": b64_encode(s),
                "enc_pub_b64": b64_encode(e),
                "fingerprint_b64": b64_encode(f.as_bytes()),
                "display": f.display().as_str(),
            })
        })
        .collect();
    json!({ "aad": aad_cases, "ids": id_cases, "fingerprints": fpr_cases })
}

pub fn signing() -> Value {
    let pair = KeyPair::from_secret_bytes(&seq::<64>(0x40));
    let public = pair.public();
    let jcs_cases: Vec<Value> = [
        json!({ "b": [1, "two", null, true], "a": { "y": -1, "x": "\u{e9}\n" } }),
        json!({ "\u{20ac}": 1, "\r": 2, "\u{1f600}": 3, "\u{fb33}": 4, "1": 5 }),
    ]
    .iter()
    .map(|v| json!({ "input": v, "jcs": String::from_utf8(secrets_core::jcs::to_vec(v).unwrap_or_default()).unwrap_or_default() }))
    .collect();
    let body = json!({ "project_id": "prj_00000000000000000000000000", "seq": 1, "type": "genesis" });
    let sig_cases: Vec<Value> = [Purpose::Log, Purpose::Record]
        .iter()
        .map(|purpose| {
            let input = secrets_core::keys::signing_input(*purpose, &body).unwrap_or_default();
            json!({
                "purpose": purpose.as_str(),
                "body": body,
                "signing_input_b64": b64_encode(&input),
                "signature_b64": b64_encode(&pair.sig.sign_raw(&input).0),
            })
        })
        .collect();
    json!({
        "key": {
            "secret_b64": b64_encode(pair.secret_bytes().as_ref()),
            "sig_pub_b64": b64_encode(public.sig.as_bytes()),
            "enc_pub_b64": b64_encode(&public.enc.0),
            "fingerprint": public.fingerprint().display().as_str(),
        },
        "jcs": jcs_cases,
        "signatures": sig_cases,
    })
}

pub fn render(value: &Value) -> String {
    let mut out = serde_json::to_string_pretty(value).unwrap_or_default();
    out.push('\n');
    out
}
