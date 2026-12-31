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

#[test]
fn committed_env_key_wraps_open_in_both_suites() {
    use secrets_core::encoding::{b64_decode, b64_decode_array};
    use secrets_core::envelope::{EnvKeyRef, EnvKeyWrap, unwrap_env_key};
    use secrets_core::id::{Device, Env, Id, Project};
    use secrets_core::keys::{KeyPair, XWingKey};
    use secrets_core::wrap::Suite;

    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/test-vectors");
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("envelopes.json")).unwrap()).unwrap();
    for (name, suite) in [("env_key_wrap", Suite::X25519), ("env_key_wrap_xwing", Suite::XWing)] {
        let case = &v[name];
        let keys =
            KeyPair::from_secret_bytes(&b64_decode_array(case["recipient_secret_b64"].as_str().unwrap()).unwrap())
                .unwrap();
        let project: Id<Project> = serde_json::from_value(case["project_id"].clone()).unwrap();
        let env: Id<Env> = serde_json::from_value(case["env_id"].clone()).unwrap();
        let device: Id<Device> = serde_json::from_value(case["recipient_id"].clone()).unwrap();
        let sealed = b64_decode(case["sealed_b64"].as_str().unwrap()).unwrap();
        let wrap = EnvKeyWrap::from_parts(suite, &sealed).unwrap();
        let at = EnvKeyRef { project: &project, env: &env, epoch: 2 };
        let key = unwrap_env_key(&keys, at, &device, &wrap).unwrap();
        assert_eq!(key.as_bytes().as_slice(), b64_decode(case["env_key_b64"].as_str().unwrap()).unwrap(), "{name}");
    }
    let x = &v["xwing_key"];
    let keys = KeyPair::from_secret_bytes(&b64_decode_array(x["pair_secret_b64"].as_str().unwrap()).unwrap()).unwrap();
    assert_eq!(keys.xwing.as_bytes().as_slice(), b64_decode(x["seed_b64"].as_str().unwrap()).unwrap());
    let key = b64_decode(x["xwing_pub_b64"].as_str().unwrap()).unwrap();
    let binding = secrets_core::keys::Signature(b64_decode_array(x["binding_b64"].as_str().unwrap()).unwrap());
    let checked = XWingKey::verified(&keys.public().sig, &key, &binding).unwrap();
    assert_eq!(Some(checked), keys.public().xwing);
    let body = &x["binding_body"];
    assert_eq!(body["enc_key"], x["xwing_pub_b64"]);
    assert_eq!(body["suite"], "xwing");
    let input = secrets_core::keys::signing_input(secrets_core::keys::Purpose::EncKey, body).unwrap();
    assert_eq!(input, b64_decode(x["binding_input_b64"].as_str().unwrap()).unwrap());
    assert!(keys.public().sig.verify_raw(&input, &binding).is_ok());
    let case = &v["env_key_wrap_xwing"];
    let wire: EnvKeyWrap = serde_json::from_value(case["json"].clone()).unwrap();
    assert_eq!(wire.suite(), Suite::XWing);
    assert_eq!(wire.to_vec(), b64_decode(case["sealed_b64"].as_str().unwrap()).unwrap());
}

#[test]
fn committed_device_envelopes_open_in_both_suites_and_xwing_uses_the_pair_key() {
    use auth_chad_e2ee::{DeviceContext, DeviceEnvelope, DeviceKey, DeviceSuite, open_on_device};
    use secrets_core::encoding::{b64_decode, b64_decode_array};
    use secrets_core::id::{Device, Id, User};

    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/test-vectors");
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("envelopes.json")).unwrap()).unwrap();
    let b64 = |case: &serde_json::Value, name: &str| b64_decode(case[name].as_str().unwrap()).unwrap();
    for (name, suite, secret) in [
        ("identity_to_device", DeviceSuite::X25519, "device_enc_secret_b64"),
        ("identity_to_device_xwing", DeviceSuite::XWing, "device_seed_b64"),
    ] {
        let case = &v[name];
        let user: Id<User> = serde_json::from_value(case["user_id"].clone()).unwrap();
        let device: Id<Device> = serde_json::from_value(case["device_id"].clone()).unwrap();
        let encoded = user.encode();
        let to = DeviceContext {
            namespace: "secrets/v1",
            user: encoded.as_str(),
            device: auth_chad_core::DeviceId(*device.as_bytes()),
        };
        assert_eq!(to.info(), b64(case, "info_b64"), "{name}");
        let key = DeviceKey::from_bytes(suite, b64_decode_array(case[secret].as_str().unwrap()).unwrap());
        let tag = b64(case, "tag_b64");
        let envelope = DeviceEnvelope {
            suite,
            enc: b64(case, "enc_b64"),
            ciphertext: b64(case, "ciphertext_b64").try_into().unwrap(),
            tag: tag.try_into().unwrap(),
        };
        let opened = open_on_device(&key, to, &envelope).unwrap();
        assert_eq!(opened.as_slice(), b64(case, "identity_secret_b64"), "{name}");
    }
    let xwing = &v["identity_to_device_xwing"];
    assert_eq!(xwing["device_seed_b64"], v["xwing_key"]["seed_b64"]);
    assert_eq!(xwing["device_xwing_pub_b64"], v["xwing_key"]["xwing_pub_b64"], "the device's X-Wing key is its pair's");
}
