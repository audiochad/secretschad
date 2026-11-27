use std::path::Path;

#[test]
fn committed_vectors_match_generator() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/test-vectors");
    for (name, build) in secrets_test_vectors::FILES {
        let committed = std::fs::read_to_string(dir.join(name)).unwrap();
        assert_eq!(
            committed,
            secrets_test_vectors::render(&build()),
            "{name} is stale: run cargo run -p secrets-test-vectors"
        );
    }
}

#[test]
fn every_committed_record_opens_with_its_type() {
    use secrets_core::encoding::{b64_decode, b64_decode_array};
    use secrets_core::envelope::EnvKey;
    use secrets_core::id::{Env, Id};
    use secrets_core::keys::VerifyingKey;
    use secrets_core::record::{EnvSubkeys, Record, open_record};
    use secrets_core::value::SecretType;

    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/test-vectors");
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("records.json")).unwrap()).unwrap();
    let key = EnvKey::from_bytes(b64_decode_array(v["env_key_b64"].as_str().unwrap()).unwrap());
    let env: Id<Env> = serde_json::from_value(v["env_id"].clone()).unwrap();
    let keys = EnvSubkeys::derive(&key, &env, 2).unwrap();
    let writer =
        VerifyingKey::from_bytes(&b64_decode_array(v["writer_sig_pub_b64"].as_str().unwrap()).unwrap()).unwrap();
    let old = v["records"].as_array().unwrap().iter().map(|r| (r, "string"));
    let typed = v["typed_records"].as_array().unwrap().iter().map(|r| (r, r["type"].as_str().unwrap()));
    let mut seen = 0;
    for (case, kind) in old.chain(typed) {
        let record: Record = serde_json::from_value(case["record"].clone()).unwrap();
        assert_eq!(b64_decode(case["hash_b64"].as_str().unwrap()).unwrap(), record.hash().unwrap());
        let opened = open_record(&keys, &writer, &record).unwrap();
        assert_eq!(opened.value.as_deref().map(String::as_str), case["value"].as_str());
        assert_eq!(opened.kind, SecretType::parse(kind).unwrap());
        seen += 1;
    }
    assert_eq!(seen, 4);
}
