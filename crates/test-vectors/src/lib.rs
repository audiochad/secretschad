use secrets_core::encoding::{aad, b64_encode};
use secrets_core::fingerprint::Fingerprint;
use secrets_core::id::{Id, Project};
use serde_json::{Value, json};

pub type Builder = fn() -> Value;

pub const FILES: &[(&str, Builder)] = &[("encoding.json", encoding)];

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

pub fn render(value: &Value) -> String {
    let mut out = serde_json::to_string_pretty(value).unwrap_or_default();
    out.push('\n');
    out
}
