use auth_chad_core::Draws;
use auth_chad_e2ee::{Context, DeviceContext, DeviceKey, DeviceSuite, Method, RecoveryKey, seal, seal_to_device};
use secrets_core::encoding::{aad, b64_encode};
use secrets_core::envelope::{EnvKey, EnvKeyRef, EnvKeyWrap, wrap_env_key, wrap_env_key_x25519};
use secrets_core::fingerprint::Fingerprint;
use secrets_core::id::{Device, Env, Id, Project, Secret, User};
use secrets_core::keys::{KeyPair, PublicKeys, Purpose};
use secrets_core::log::{Access, EntryBody, Head, RotateReason, Rotation, SignedEntry, project_id, replay, sign_entry};
use secrets_core::ports::{FixedClock, UnixTime};
use secrets_core::record::{EnvSubkeys, RecordContext, Writer, seal_record};
use secrets_core::testing::SeqRng;
use secrets_core::value::{SecretType, TypedValue};
use secrets_core::{Error, LogError};
use serde_json::{Value, json};

pub type Builder = fn() -> Value;

pub const FILES: &[(&str, Builder)] = &[
    ("encoding.json", encoding),
    ("signing.json", signing),
    ("envelopes.json", envelopes),
    ("records.json", records),
    ("log.json", log),
];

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
    let recovery_cases: Vec<Value> = [[0u8; 32], [0xff; 32], seq::<32>(0x90)]
        .into_iter()
        .map(|k| json!({ "key_b64": b64_encode(&k), "display": RecoveryKey::from_bytes(k).display().as_str() }))
        .collect();
    json!({ "aad": aad_cases, "ids": id_cases, "fingerprints": fpr_cases, "recovery_keys": recovery_cases })
}

pub fn signing() -> Value {
    let Ok(pair) = KeyPair::from_secret_bytes(&seq::<64>(0x40)) else { return Value::Null };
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

struct Dice(SeqRng);

impl Draws for Dice {
    fn fill(&mut self, _: &'static str, out: &mut [u8]) {
        rand_core::Rng::fill_bytes(&mut self.0, out);
    }
}

pub fn envelopes() -> Value {
    let Ok(identity) = KeyPair::from_secret_bytes(&seq::<64>(0x40)) else { return Value::Null };
    let Ok(device) = KeyPair::from_secret_bytes(&seq::<64>(0x80)) else { return Value::Null };
    let user: Id<User> = Id::from_bytes(seq::<16>(1));
    let dev: Id<Device> = Id::from_bytes(seq::<16>(2));
    let project: Id<Project> = Id::from_bytes(seq::<16>(3));
    let env: Id<Env> = Id::from_bytes(seq::<16>(4));
    let unlock = seq::<32>(0xa0);
    let secret = b64_encode(identity.secret_bytes().as_ref());
    let envelopes: Vec<Value> = [(Method::Prf, "cred-abc"), (Method::Recovery, "recovery")]
        .iter()
        .map(|(method, kid)| {
            let encoded = user.encode();
            let context = Context { namespace: "secrets/v1", user: encoded.as_str(), kid, method: *method };
            let e = seal(&mut Dice(SeqRng(0x10)), &unlock, context, &identity.secret_bytes());
            json!({
                "user_id": user.encode().as_str(),
                "kid": kid,
                "method": method.as_str(),
                "unlock_secret_b64": b64_encode(&unlock),
                "identity_secret_b64": secret,
                "salt_b64": e.as_ref().map_or_default(|e| b64_encode(&e.salt)),
                "nonce_b64": e.as_ref().map_or_default(|e| b64_encode(&e.nonce)),
                "ciphertext_b64": e.as_ref().map_or_default(|e| b64_encode(&e.ciphertext)),
                "tag_b64": e.as_ref().map_or_default(|e| b64_encode(&e.tag)),
            })
        })
        .collect();
    let encoded = user.encode();
    let to = DeviceContext {
        namespace: "secrets/v1",
        user: encoded.as_str(),
        device: auth_chad_core::DeviceId(*dev.as_bytes()),
    };
    let ek = EnvKey::from_bytes(seq::<32>(0xc0));
    let at = EnvKeyRef { project: &project, env: &env, epoch: 2 };
    let ek_wrap = wrap_env_key_x25519(&mut SeqRng(0x30), &ek, at, &dev, &device.public().enc);
    let xwing_wrap = wrap_env_key(&mut SeqRng(0x30), &ek, at, &dev, device.public_ref());
    let Some(xwing) = device.public().xwing else { return Value::Null };
    let binding_body = json!({ "enc_key": b64_encode(xwing.key()), "suite": "xwing" });
    let binding_input = secrets_core::keys::signing_input(Purpose::EncKey, &binding_body).unwrap_or_default();
    let info = aad(
        b"secrets/v1/ek-wrap",
        &[
            project.encode().as_str().as_bytes(),
            env.encode().as_str().as_bytes(),
            &2u32.to_be_bytes(),
            dev.encode().as_str().as_bytes(),
        ],
    )
    .unwrap_or_default();
    json!({
        "identity_envelopes": envelopes,
        "identity_to_device": identity_to_device_x25519(&device, &identity, to),
        "identity_to_device_xwing": identity_to_device_xwing(&device, &identity, to),
        "env_key_wrap": {
            "project_id": project.encode().as_str(),
            "env_id": env.encode().as_str(),
            "epoch": 2,
            "recipient_id": dev.encode().as_str(),
            "recipient_secret_b64": b64_encode(device.secret_bytes().as_ref()),
            "env_key_b64": b64_encode(ek.as_bytes()),
            "sealed_b64": ek_wrap.map_or_default(|s| b64_encode(&s.to_vec())),
        },
        "xwing_key": {
            "format": "seed = HKDF-SHA256(ikm = key pair secret (64 bytes), salt = none, info = \"secrets/v1/xwing-seed\"); the X-Wing key pair of the seed (draft-connolly-cfrg-xwing-kem-10); binding = Ed25519 signature, purpose enc-key",
            "pair_secret_b64": b64_encode(device.secret_bytes().as_ref()),
            "seed_b64": b64_encode(device.xwing.as_bytes()),
            "xwing_pub_b64": b64_encode(xwing.key()),
            "sig_pub_b64": b64_encode(device.public().sig.as_bytes()),
            "binding_body": binding_body,
            "binding_input_b64": b64_encode(&binding_input),
            "binding_b64": b64_encode(&xwing.binding().0),
        },
        "env_key_wrap_xwing": {
            "format": "HPKE base mode, X-Wing (KEM 0x647a, non-contributory X25519 results refused), HKDF-SHA256, ChaCha20-Poly1305, empty AAD; sealed = enc (1120 bytes) || ciphertext || tag",
            "project_id": project.encode().as_str(),
            "env_id": env.encode().as_str(),
            "epoch": 2,
            "recipient_id": dev.encode().as_str(),
            "recipient_secret_b64": b64_encode(device.secret_bytes().as_ref()),
            "env_key_b64": b64_encode(ek.as_bytes()),
            "info_b64": b64_encode(&info),
            "encap_randomness_b64": b64_encode(&seq::<64>(0x30)),
            "sealed_b64": xwing_wrap.as_ref().map_or_default(|s| b64_encode(&s.to_vec())),
            "json": xwing_wrap.ok().map(|w: EnvKeyWrap| serde_json::to_value(w).unwrap_or_default()),
        },
    })
}

/// authchad's device envelope in suite `x25519`, as devices from before authchad 0.5.0 have it.
fn identity_to_device_x25519(device: &KeyPair, identity: &KeyPair, to: DeviceContext<'_>) -> Value {
    let (suite, public) = (DeviceSuite::X25519, device.public().enc.0);
    let sealed = seal_to_device(&mut Dice(SeqRng(0x20)), suite, &public, to, &identity.secret_bytes());
    json!({
        "format": "authchad's device envelope (spec 12, User devices): HPKE base mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305, info binding namespace, user and device",
        "namespace": to.namespace,
        "user_id": to.user,
        "device_id": Id::<Device>::from_bytes(to.device.0).encode().as_str(),
        "device_enc_secret_b64": b64_encode(device.enc.as_bytes()),
        "identity_secret_b64": b64_encode(identity.secret_bytes().as_ref()),
        "info_b64": b64_encode(&to.info()),
        "enc_b64": sealed.as_ref().map_or_default(|s| b64_encode(&s.enc)),
        "ciphertext_b64": sealed.as_ref().map_or_default(|s| b64_encode(&s.ciphertext)),
        "tag_b64": sealed.as_ref().map_or_default(|s| b64_encode(&s.tag)),
    })
}

/// authchad's device envelope in suite `xwing`, to the X-Wing key of the device's key pair.
fn identity_to_device_xwing(device: &KeyPair, identity: &KeyPair, to: DeviceContext<'_>) -> Value {
    let key = DeviceKey::from_bytes(DeviceSuite::XWing, *device.xwing.as_bytes());
    let public = key.public().unwrap_or_default();
    let sealed = seal_to_device(&mut Dice(SeqRng(0x28)), DeviceSuite::XWing, &public, to, &identity.secret_bytes());
    json!({
        "format": "authchad's device envelope, suite xwing (spec 12, User devices): HPKE base mode, X-Wing (KEM 0x647a, non-contributory X25519 results refused), HKDF-SHA256, ChaCha20-Poly1305, the same info; the device's X-Wing key is the one of its key pair (xwing_key)",
        "namespace": to.namespace,
        "user_id": to.user,
        "device_id": Id::<Device>::from_bytes(to.device.0).encode().as_str(),
        "suite": "xwing",
        "device_seed_b64": b64_encode(device.xwing.as_bytes()),
        "device_xwing_pub_b64": b64_encode(&public),
        "identity_secret_b64": b64_encode(identity.secret_bytes().as_ref()),
        "info_b64": b64_encode(&to.info()),
        "enc_b64": sealed.as_ref().map_or_default(|s| b64_encode(&s.enc)),
        "ciphertext_b64": sealed.as_ref().map_or_default(|s| b64_encode(&s.ciphertext)),
        "tag_b64": sealed.as_ref().map_or_default(|s| b64_encode(&s.tag)),
    })
}

pub fn records() -> Value {
    let Ok(writer) = KeyPair::from_secret_bytes(&seq::<64>(0x40)) else { return Value::Null };
    let project: Id<Project> = Id::from_bytes(seq::<16>(3));
    let env: Id<Env> = Id::from_bytes(seq::<16>(4));
    let secret: Id<Secret> = Id::from_bytes(seq::<16>(5));
    let user: Id<User> = Id::from_bytes(seq::<16>(1));
    let ek = EnvKey::from_bytes(seq::<32>(0xc0));
    let Ok(keys) = EnvSubkeys::derive(&ek, &env, 2) else { return Value::Null };
    let clock = FixedClock(UnixTime(1_795_464_840));
    let ctx = |version, prev| RecordContext {
        project: &project,
        env: &env,
        secret: &secret,
        version,
        epoch: 2,
        log_seq: 7,
        prev,
        writer: Writer::User(user),
    };
    let Ok(first) = seal_record(
        &mut SeqRng(0x50),
        &clock,
        &keys,
        &writer.sig,
        ctx(1, None),
        "DATABASE_URL",
        Some(TypedValue::string("postgres://u:p@db/app?x=\"1\"")),
    ) else {
        return Value::Null;
    };
    let Ok(second) =
        seal_record(&mut SeqRng(0x60), &clock, &keys, &writer.sig, ctx(2, Some(&first)), "DATABASE_URL", None)
    else {
        return Value::Null;
    };
    let typed = |n: u8, name: &str, kind: SecretType, value: &str| {
        let secret: Id<Secret> = Id::from_bytes(seq::<16>(n));
        let ctx = RecordContext { secret: &secret, ..ctx(1, None) };
        let value = TypedValue::new(kind, value);
        seal_record(&mut SeqRng(n), &clock, &keys, &writer.sig, ctx, name, Some(value)).ok().map(|record| {
            json!({
                "name": name,
                "name_hmac_b64": keys.name_hmac(name).map_or_default(|h| b64_encode(&h)),
                "type": kind,
                "value": value.text,
                "hash_b64": record.hash().map_or_default(|h| b64_encode(&h)),
                "record": record,
            })
        })
    };
    let Some(list) = typed(0x70, "ALLOWED_HOSTS", SecretType::List, "[\"a.example.com\",\"b.example.com\",8080,true]")
    else {
        return Value::Null;
    };
    let Some(config) = typed(0x80, "SERVICE_CONFIG", SecretType::Json, "{\"region\":\"eu\",\"retries\":[1,2,4]}")
    else {
        return Value::Null;
    };
    json!({
        "typed_records": [list, config],
        "env_key_b64": b64_encode(ek.as_bytes()),
        "env_id": env.encode().as_str(),
        "epoch": 2,
        "writer_sig_pub_b64": b64_encode(writer.public().sig.as_bytes()),
        "name": "DATABASE_URL",
        "name_hmac_b64": keys.name_hmac("DATABASE_URL").map_or_default(|h| b64_encode(&h)),
        "records": [
            { "record": first, "value": "postgres://u:p@db/app?x=\"1\"", "hash_b64": first.hash().map_or_default(|h| b64_encode(&h)) },
            { "record": second, "value": null, "hash_b64": second.hash().map_or_default(|h| b64_encode(&h)) },
        ],
    })
}

struct LogBuilder {
    project: Id<Project>,
    clock: FixedClock,
    entries: Vec<SignedEntry>,
}

impl LogBuilder {
    fn head(&self) -> Option<Head> {
        self.entries.last().and_then(|e| e.head().ok())
    }

    fn signed(&self, by: &KeyPair, author: Id<User>, body: EntryBody) -> Option<SignedEntry> {
        sign_entry(&self.clock, &by.sig, &author, &self.project, self.head(), body).ok()
    }

    fn push(&mut self, by: &KeyPair, author: Id<User>, body: EntryBody) -> Option<()> {
        let e = self.signed(by, author, body)?;
        self.entries.push(e);
        Some(())
    }
}

fn error_name(e: Error) -> &'static str {
    match e {
        Error::BadSignature => "bad_signature",
        Error::Log(LogError::Chain) => "chain",
        Error::Log(LogError::Forbidden) => "forbidden",
        Error::Log(LogError::PendingRotation) => "pending_rotation",
        Error::Log(LogError::Inconsistent) => "inconsistent",
        _ => "other",
    }
}

fn hashes(entries: &[SignedEntry]) -> Vec<String> {
    entries.iter().map(|e| e.hash().map_or_default(|h| b64_encode(&h))).collect()
}

pub fn log() -> Value {
    build_log().unwrap_or(Value::Null)
}

fn build_log() -> Option<Value> {
    let owner = KeyPair::from_secret_bytes(&seq::<64>(0x40)).ok()?;
    let writer = KeyPair::from_secret_bytes(&seq::<64>(0x80)).ok()?;
    let device = KeyPair::from_secret_bytes(&seq::<64>(0xa0)).ok()?.public();
    let (a, b): (Id<User>, Id<User>) = (Id::from_bytes(seq::<16>(1)), Id::from_bytes(seq::<16>(2)));
    let kept = KeyPair::from_secret_bytes(&seq::<64>(0xc0)).ok()?.public();
    let (dev, kept_dev): (Id<Device>, Id<Device>) = (Id::from_bytes(seq::<16>(6)), Id::from_bytes(seq::<16>(8)));
    let (prod, staging): (Id<Env>, Id<Env>) = (Id::from_bytes(seq::<16>(4)), Id::from_bytes(seq::<16>(7)));
    let nonce = seq::<32>(0xe0);
    let project_id = project_id(&a, &owner.public().fingerprint(), &nonce).ok()?;
    let mut log = LogBuilder { project: project_id, clock: FixedClock(UnixTime(1_795_464_840)), entries: Vec::new() };
    let fpr = |k: &KeyPair| k.public().fingerprint();
    let env_key = |env: &Id<Env>, epoch: u32| {
        let mut bytes = seq::<32>(0x30);
        bytes[0] = env.as_bytes()[0];
        bytes[1] = u8::try_from(epoch).unwrap_or(0);
        EnvKey::from_bytes(bytes)
    };
    let commit = |env: &Id<Env>, epoch: u32| {
        env_key(env, epoch).commitment(EnvKeyRef { project: &project_id, env, epoch }).unwrap_or_default()
    };
    let rotate =
        |env_id, epoch, reason| EntryBody::Rotate { env_id, epoch, reason, key_commitment: commit(&env_id, epoch) };
    log.push(
        &owner,
        a,
        EntryBody::Genesis { project_name: "app".into(), user_id: a, identity_fpr: fpr(&owner), nonce },
    )?;
    log.push(&owner, a, EntryBody::EnvCreate { env_id: prod, env_name: "production".into() })?;
    log.push(&owner, a, rotate(prod, 1, RotateReason::Create))?;
    log.push(
        &owner,
        a,
        EntryBody::MemberAdd { user_id: b, identity_fpr: fpr(&writer), role: secrets_core::log::Role::Writer },
    )?;
    let forbidden = log.signed(&writer, b, EntryBody::ProjectRename { project_name: "mine".into() })?;
    let mut bad_sig = log.entries.clone();
    if let Some(last) = bad_sig.last_mut() {
        last.sig[0] ^= 1;
    }
    log.push(
        &owner,
        a,
        EntryBody::DeviceGrant { device_id: dev, device_fpr: device.fingerprint(), env_id: prod, access: Access::Read },
    )?;
    log.push(&owner, a, EntryBody::EnvCreate { env_id: staging, env_name: "staging".into() })?;
    log.push(&owner, a, rotate(staging, 1, RotateReason::Create))?;
    let grant = EntryBody::DeviceGrant {
        device_id: kept_dev,
        device_fpr: kept.fingerprint(),
        env_id: staging,
        access: Access::ReadWrite,
    };
    log.push(&owner, a, grant)?;
    let rotations = vec![Rotation { env_id: prod, epoch: 2 }, Rotation { env_id: staging, epoch: 2 }];
    log.push(&owner, a, EntryBody::MemberRemove { user_id: b, devices: vec![dev], rotations })?;
    let pending = log.entries.clone();
    log.push(&owner, a, rotate(prod, 2, RotateReason::Removal))?;
    log.push(&owner, a, rotate(staging, 2, RotateReason::Removal))?;

    let keys: Vec<PublicKeys> = vec![owner.public(), writer.public(), device, kept];
    let state = replay(&log.entries, keys.as_slice()).ok()?;
    let mut forbidden_log = log.entries.get(..4)?.to_vec();
    forbidden_log.push(forbidden);
    let invalid: Vec<Value> = [("bad_signature", bad_sig), ("forbidden", forbidden_log), ("pending_rotation", pending)]
        .into_iter()
        .map(|(name, entries)| {
            let error = replay(&entries, keys.as_slice()).err().map_or("none", error_name);
            json!({ "name": name, "error": error, "entries": entries })
        })
        .collect();
    let key_json: Vec<Value> = keys
        .iter()
        .map(|k| json!({ "sig_pub_b64": b64_encode(k.sig.as_bytes()), "enc_pub_b64": b64_encode(&k.enc.0), "fingerprint_b64": b64_encode(k.fingerprint().as_bytes()) }))
        .collect();
    let env_keys: Vec<Value> = [(prod, 1), (prod, 2), (staging, 1), (staging, 2)]
        .iter()
        .map(|(env, epoch)| {
            json!({ "env_id": env, "epoch": epoch, "key_b64": b64_encode(env_key(env, *epoch).as_bytes()) })
        })
        .collect();
    Some(json!({
        "keys": key_json,
        "env_keys": env_keys,
        "entries": log.entries,
        "entry_hashes_b64": hashes(&log.entries),
        "final": {
            "project_name": state.name(),
            "members": state.members().iter().map(|m| json!({ "user_id": m.user, "role": m.role })).collect::<Vec<_>>(),
            "envs": state.envs().iter().map(|e| json!({ "env_id": e.id, "name": e.name, "epoch": e.epoch })).collect::<Vec<_>>(),
            "grants": state.grants().iter().map(|g| json!({ "device_id": g.device, "env_id": g.env, "access": g.access })).collect::<Vec<_>>(),
        },
        "invalid": invalid,
    }))
}

fn sorted(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_unstable_by_key(|(k, _)| *k);
            Value::Object(entries.into_iter().map(|(k, v)| (k.clone(), sorted(v))).collect())
        }
        Value::Array(items) => Value::Array(items.iter().map(sorted).collect()),
        other => other.clone(),
    }
}

pub fn render(value: &Value) -> String {
    let mut out = serde_json::to_string_pretty(&sorted(value)).unwrap_or_default();
    out.push('\n');
    out
}
