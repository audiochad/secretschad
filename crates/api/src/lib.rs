use std::borrow::Cow;

use auth_chad_core::{DeviceId, UnixTime};
use auth_chad_e2ee::Envelope as IdentityEnvelope;
use auth_chad_passkey::Assertion;
use secrets_core::envelope::EnvKeyWrap;
use secrets_core::id::{Device, Env, Id, Project, Secret, User};
use secrets_core::keys::{EncryptionPublic, PublicKeys, Signature, VerifyingKey, XWingKey};
use secrets_core::log::Access;
use secrets_core::log::SignedEntry;
use secrets_core::record::{HASH_LEN, Record, Writer};
use serde::{Deserialize, Serialize};

mod brand;

pub use brand::{WebBrand, WebBrandConfig};

pub const PROTOCOL_VERSION: &str = "1";

/// An environment key sealed to one recipient. The JSON names its `suite` (`x25519` when absent) next to `sealed`.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct WrapDto {
    pub env_id: Id<Env>,
    pub epoch: u32,
    pub recipient: Writer,
    #[serde(flatten)]
    pub sealed: EnvKeyWrap,
}

/// A slot of an environment key: an environment, an epoch and a recipient.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct WrapSlotDto {
    pub env_id: Id<Env>,
    pub epoch: u32,
    pub recipient: Writer,
}

/// `GET /v1/projects/{p}/rewraps`: the slots whose wrap is `x25519`, of current recipients in live environments.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct RewrapsResponse<'a> {
    pub slots: Cow<'a, [WrapSlotDto]>,
}

/// `POST /v1/projects/{p}/rewraps`: `xwing` wraps, each in place of the `x25519` wrap of its slot.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct RewrapRequest {
    pub wraps: Vec<WrapDto>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct CreateProjectRequest {
    pub entries: Vec<SignedEntry>,
    pub wraps: Vec<WrapDto>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct AppendLogRequest {
    pub entries: Vec<SignedEntry>,
    #[serde(default)]
    pub wraps: Vec<WrapDto>,
    #[serde(default)]
    pub records: Vec<Record>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct WriteRecordsRequest {
    pub records: Vec<Record>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct HeadResponse {
    pub seq: u64,
    #[serde(with = "secrets_core::serde_b64::array")]
    pub hash: [u8; HASH_LEN],
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct LogResponse<'a> {
    pub entries: Cow<'a, [SignedEntry]>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct WrapsResponse<'a> {
    pub wraps: Cow<'a, [WrapDto]>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct RecordsResponse<'a> {
    pub records: Cow<'a, [Record]>,
}

/// An X-Wing public key (1,216 bytes) and the signature of the key set's signing key over it.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct XWingKeyDto {
    #[serde(with = "secrets_core::serde_b64")]
    pub key: Vec<u8>,
    #[serde(with = "secrets_core::serde_b64::array")]
    pub binding: [u8; 64],
}

impl From<&XWingKey> for XWingKeyDto {
    fn from(k: &XWingKey) -> Self {
        Self { key: k.key().to_vec(), binding: k.binding().0 }
    }
}

impl XWingKeyDto {
    pub fn verified(&self, sig: &VerifyingKey) -> Result<XWingKey, secrets_core::Error> {
        XWingKey::verified(sig, &self.key, &Signature(self.binding))
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct PublicKeysDto {
    #[serde(with = "secrets_core::serde_b64::array")]
    pub sig_pub: [u8; 32],
    #[serde(with = "secrets_core::serde_b64::array")]
    pub enc_pub: [u8; 32],
    /// Absent for a key set from before X-Wing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xwing: Option<XWingKeyDto>,
}

impl From<&PublicKeys> for PublicKeysDto {
    fn from(k: &PublicKeys) -> Self {
        Self { sig_pub: k.sig.to_bytes(), enc_pub: k.enc.0, xwing: k.xwing.as_ref().map(XWingKeyDto::from) }
    }
}

impl TryFrom<&PublicKeysDto> for PublicKeys {
    type Error = secrets_core::Error;

    fn try_from(k: &PublicKeysDto) -> Result<Self, Self::Error> {
        let sig = VerifyingKey::from_bytes(&k.sig_pub)?;
        let xwing = k.xwing.as_ref().map(|x| x.verified(&sig)).transpose()?;
        Ok(Self { sig, enc: EncryptionPublic(k.enc_pub), xwing })
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct KeysResponse<'a> {
    pub keys: Cow<'a, [PublicKeysDto]>,
}

/// Where the account API is, below the issuer, when a server does not say.
pub const AUTH_PATH: &str = "/v1/auth";

fn auth_path() -> Cow<'static, str> {
    Cow::Borrowed(AUTH_PATH)
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Discovery<'a> {
    pub issuer: Cow<'a, str>,
    pub api_base: Cow<'a, str>,
    /// The path of the account API (authchad) below the issuer.
    #[serde(default = "auth_path")]
    pub auth_path: Cow<'a, str>,
    pub web_app: Cow<'a, str>,
    pub device_authorization_endpoint: Cow<'a, str>,
    pub token_endpoint: Cow<'a, str>,
    pub verification_uri: Cow<'a, str>,
    pub protocol_versions: Cow<'a, [Cow<'a, str>]>,
    pub dpop_signing_alg_values_supported: Cow<'a, [Cow<'a, str>]>,
    pub server_version: Cow<'a, str>,
}

/// A refusal, the same on every route: `{"error": "<code>"}`, with a field for some codes.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ErrorBody<'a> {
    pub error: Cow<'a, str>,
    /// Plain text for the person, from an operator's own rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<Cow<'a, str>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_id: Option<Id<Secret>>,
    /// The limit of a `limit_reached` refusal or of an operator's refusal, for example `projects_per_account`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<Cow<'a, str>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<u32>,
    /// The account that a `limit_reached` concerns, when it is not the caller: a user who would own one project more.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_id: Option<Id<User>>,
}

/// What a client shows while a device waits.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct DeviceAuthorizationResponse {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: String,
    pub expires_in: u64,
    pub interval: u64,
}

/// The `data` of a device request: the device's encryption key, and what the client says it is.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct DeviceData {
    #[serde(with = "secrets_core::serde_b64::array")]
    pub enc_key: [u8; 32],
    #[serde(default)]
    pub client_info: String,
    /// Absent from a device made before X-Wing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xwing: Option<XWingKeyDto>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct EnvAccessDto {
    pub env_id: Id<Env>,
    pub access: Access,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum ScopeDto {
    User,
    Machine { project_id: Id<Project>, envs: Vec<EnvAccessDto> },
    Unassigned,
}

/// A device request, as the account API shows it to the person who may approve it.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct DeviceRequestRow {
    pub device: DeviceId,
    pub name: String,
    pub public_key: String,
    /// The encryption key that a user device sent to authchad: the `enc_key` of its data (`x25519`), or the X-Wing
    /// key of its key pair (`xwing`).
    #[serde(default, with = "auth_chad_core::encoding::serde_b64::option")]
    pub enc_key: Option<Vec<u8>>,
    /// The suite of `enc_key`. Absent from a server from before the suites: `x25519`.
    #[serde(default)]
    pub enc_suite: Option<auth_chad_e2ee::DeviceSuite>,
    /// The request approves an existing device again, with a new encryption key.
    #[serde(default)]
    pub again: bool,
    pub scope: String,
    pub data: String,
    #[serde(default)]
    pub ip: Option<String>,
    pub created: UnixTime,
}

/// What the approving client adds to an approval, in its `app` field.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum ApproveRequest {
    /// The identity key, sealed to the device, is authchad's `envelope` field next to `app`.
    User,
    Machine {
        entries: Vec<SignedEntry>,
        wraps: Vec<WrapDto>,
    },
}

/// The `app` field of a signup: the public part of the new identity key.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct SignupApp {
    pub identity: PublicKeysDto,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct MeKeysResponse {
    pub device_id: Id<Device>,
    pub device_name: String,
    pub user_id: Option<Id<User>>,
    /// The server has the X-Wing key of the caller's key set. Absent (false) from older servers.
    #[serde(default)]
    pub xwing: bool,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ProjectsResponse<'a> {
    pub projects: Cow<'a, [Id<Project>]>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct UserDto {
    pub user_id: Id<User>,
    /// The address as the person wrote it. Shown to the account itself and to the members of its projects. An account
    /// from before addresses has none until it adds one.
    pub email: Option<String>,
    pub display_name: String,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct MeResponse {
    #[serde(flatten)]
    pub user: UserDto,
    pub admin: bool,
    /// The server sends mail: a new address is proved with a mailed code.
    pub mail: bool,
    /// Absent from older servers: then nothing is limited.
    #[serde(default)]
    pub limits: LimitsDto,
    /// When the account was created, in Unix seconds. 0 from older servers.
    #[serde(default)]
    pub created: u64,
    /// The server has the X-Wing key of the account's identity key. Absent (false) from older servers.
    #[serde(default)]
    pub xwing: bool,
}

/// `GET /v1/signup`: who may create an account on this server.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct SignupInfo {
    /// Anyone who proves an address with a mailed code. Invites work in both modes.
    pub open: bool,
}

/// `POST {auth}/signup/code`: the token of an invite for the address that a signup code proved. It works for a short
/// time, with `signup/start`.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct SignupInviteResponse {
    pub invite: String,
    pub minutes: u64,
}

/// A project and its name.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ProjectNameDto {
    pub project_id: Id<Project>,
    pub name: String,
}

/// `GET /v1/me/delete`: what a deletion of the account does.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct DeletePlanResponse {
    /// The projects where the account is the only owner. While there is one, the server refuses the deletion.
    pub sole_owner: Vec<ProjectNameDto>,
    /// Every project of the account: the request leaves each one.
    pub projects: Vec<Id<Project>>,
}

/// `DELETE /v1/projects/{p}`: the project's name, as the owner typed it.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct DeleteProjectRequest {
    pub confirm: String,
}

/// `POST {auth}/me/delete`: the typed address, and in `app` one signed `member_remove` of the caller for each project.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct DeleteAccountRequest {
    pub confirm: String,
    pub app: DeleteAccountApp,
}

/// The `app` field of `POST {auth}/me/delete`.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct DeleteAccountApp {
    pub projects: Vec<ProjectRekeyDto>,
}

/// The `app` field of `GET {auth}/me/export`: the profile.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ExportApp {
    pub email: Option<String>,
    pub display_name: String,
}

/// A server invite for one address. Admins only.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct InviteRequest {
    pub email: String,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct InviteResponse {
    pub email: String,
    /// A secret: it creates one account with `email`.
    pub link: String,
    pub expires: u64,
    /// The server mailed the link to `email`.
    pub mailed: bool,
}

/// `POST {auth}/me/identifier/start` and `POST {auth}/signup/code/start`: the server mails a code to this address.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct EmailStartRequest {
    pub address: String,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct EmailStartResponse {
    /// The state of the change, for `EmailFinishRequest`.
    pub state: String,
    pub minutes: u64,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct EmailFinishRequest {
    pub state: String,
    pub code: String,
}

/// What the account may create. A maximum of 0 is no limit.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct LimitsDto {
    pub create_projects: bool,
    pub projects_per_account: u32,
    pub envs_per_project: u32,
    pub members_per_project: u32,
    pub machines_per_project: u32,
}

impl Default for LimitsDto {
    fn default() -> Self {
        Self {
            create_projects: true,
            projects_per_account: 0,
            envs_per_project: 0,
            members_per_project: 0,
            machines_per_project: 0,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct PeopleResponse {
    pub people: Vec<UserDto>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct UserKeysResponse {
    pub user: UserDto,
    pub keys: PublicKeysDto,
    pub fingerprint: String,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ProjectRekeyDto {
    pub project_id: Id<Project>,
    #[serde(flatten)]
    pub change: AppendLogRequest,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ReplaceIdentityRequest {
    pub ceremony: String,
    pub credential: Assertion,
    pub identity: PublicKeysDto,
    #[serde(with = "secrets_core::serde_b64::array")]
    pub signature: [u8; 64],
    pub envelope: IdentityEnvelope,
    pub recovery_envelope: IdentityEnvelope,
    /// The Ed25519 public key of the new recovery key's signer.
    #[serde(with = "secrets_core::serde_b64::array")]
    pub recovery_verifier: [u8; 32],
    /// The ML-DSA-65 public key of the composite verifier. Absent from an older client.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "auth_chad_core::encoding::serde_b64::option")]
    pub recovery_verifier_mldsa: Option<Vec<u8>>,
    pub projects: Vec<ProjectRekeyDto>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct AuditEventDto {
    pub time: u64,
    pub action: String,
    pub actor: Option<Writer>,
    pub device_id: Option<Id<Device>>,
    pub ip: Option<String>,
    pub env_id: Option<Id<Env>>,
    pub secret_id: Option<Id<Secret>>,
    pub number: Option<u64>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct AuditResponse {
    pub events: Vec<AuditEventDto>,
    pub next: Option<u64>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct DeviceDto {
    pub device_id: Id<Device>,
    pub device_name: String,
    pub fingerprint: String,
    pub created: u64,
    pub revoked: bool,
}

/// A new name for a device: not blank, at most 64 characters, no control characters. The body of
/// `PATCH /v1/projects/{p}/devices/{d}` (a machine, for an owner) and of the account API's `PATCH /devices/{id}`.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct RenameDeviceRequest {
    pub name: String,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct DevicesResponse {
    pub devices: Vec<DeviceDto>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct EnvRefDto {
    pub project_id: Id<Project>,
    pub env_id: Id<Env>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct RotationsResponse {
    pub rotation_required: Vec<EnvRefDto>,
}

/// The account API's answers that clients read. Its IDs are base64url.
pub mod auth {
    use auth_chad_core::{DeviceId, SessionId, UnixTime};
    use serde::{Deserialize, Serialize};

    /// A device of the user, from `GET {auth}/devices`.
    #[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
    pub struct Device {
        pub id: DeviceId,
        pub name: String,
        pub kind: String,
        pub scope: String,
        pub public_key: String,
        pub data: String,
        pub created: UnixTime,
        pub revoked: bool,
    }

    /// From `GET {auth}/events`, newest first.
    #[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
    pub struct Event {
        pub id: String,
        pub time: UnixTime,
        pub action: String,
        pub target: Option<String>,
        pub ip: Option<String>,
        pub device: Option<DeviceId>,
    }

    #[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
    pub struct Invite {
        pub id: String,
        pub identifier: Option<String>,
        pub data: String,
        pub expires: UnixTime,
    }

    #[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
    pub struct NewInvite {
        pub token: String,
        pub expires: UnixTime,
    }

    /// From `GET {auth}/recovery`.
    #[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
    pub struct RecoveryStatus {
        pub ready_at: Option<UnixTime>,
        /// After a recovery: until then, an older passkey can undo it.
        pub hold_until: Option<UnixTime>,
        pub has_key: bool,
        /// The recovery key's verifier is the composite of ML-DSA-65 and Ed25519. Absent (false) from an older
        /// server.
        #[serde(default)]
        pub key_composite: bool,
    }

    #[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
    pub struct Session {
        pub id: SessionId,
        pub kind: String,
        pub created: UnixTime,
        pub renewed: UnixTime,
        pub current: bool,
        pub view: bool,
        /// The passkey that opened it, as in the list of passkeys.
        #[serde(default)]
        pub passkey: Option<String>,
    }

    #[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
    pub struct Passkey {
        pub id: String,
        pub created: UnixTime,
        pub last_used: Option<UnixTime>,
        pub syncs: bool,
    }

    /// From `GET {auth}/me/export`: what the account API knows about the account, and this application's part.
    #[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
    pub struct Export {
        pub identifier: Option<String>,
        pub created: UnixTime,
        pub devices: Vec<ExportDevice>,
        pub passkeys: Vec<ExportPasskey>,
        /// Newest first, at most 10,000.
        pub events: Vec<ExportEvent>,
        pub app: super::ExportApp,
    }

    #[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
    pub struct ExportDevice {
        pub name: String,
        pub machine: bool,
        pub created: UnixTime,
        pub revoked: bool,
    }

    #[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
    pub struct ExportPasskey {
        pub created: UnixTime,
        pub last_used: Option<UnixTime>,
        pub syncs: bool,
    }

    #[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
    pub struct ExportEvent {
        pub time: UnixTime,
        pub action: String,
        pub target: Option<String>,
        pub ip: Option<String>,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    use secrets_core::keys::KeyPair;
    use secrets_core::testing::SeqRng;
    use secrets_core::wrap::{Sealed, SealedXWing, Suite};

    fn wrap(sealed: EnvKeyWrap) -> WrapDto {
        WrapDto {
            env_id: Id::from_bytes([1; 16]),
            epoch: 2,
            recipient: Writer::Device(Id::from_bytes([3; 16])),
            sealed,
        }
    }

    #[test]
    fn wrap_dto_json_shape() {
        let w = wrap(EnvKeyWrap::X25519(Sealed { enc: [4; 32], ciphertext: [5; 32], tag: [6; 16] }));
        let v = serde_json::to_value(&w).unwrap();
        assert_eq!(v["recipient"]["kind"], "device");
        assert_eq!(v["epoch"], 2);
        assert_eq!(v["suite"], "x25519");
        assert_eq!(v["sealed"].as_str().unwrap().len(), 107);
        assert_eq!(serde_json::from_value::<WrapDto>(v.clone()).unwrap(), w);
        let mut old = v;
        old.as_object_mut().unwrap().remove("suite");
        assert_eq!(serde_json::from_value::<WrapDto>(old).unwrap(), w, "a wrap from before suites");
        let sealed = SealedXWing { enc: Box::new([4; 1120]), ciphertext: [5; 32], tag: [6; 16] };
        let w = wrap(EnvKeyWrap::XWing(sealed));
        let v = serde_json::to_value(&w).unwrap();
        assert_eq!(v["suite"], "xwing");
        assert_eq!(v["sealed"].as_str().unwrap().len(), 1558);
        assert_eq!(serde_json::from_value::<WrapDto>(v).unwrap(), w);
    }

    #[test]
    fn sealed_rejects_wrong_length() {
        let user = serde_json::json!({ "kind": "user", "id": "usr_00000000000000000000000000" });
        let x25519 = secrets_core::encoding::b64_encode(&[0; 80]);
        for (suite, sealed) in [(None, "AAAA"), (Some("xwing"), x25519.as_str()), (Some("mlkem"), x25519.as_str())] {
            let mut v = serde_json::json!({ "env_id": Id::<Env>::from_bytes([1; 16]), "epoch": 1,
                "recipient": user, "sealed": sealed });
            if let Some(s) = suite {
                v["suite"] = s.into();
            }
            assert!(serde_json::from_value::<WrapDto>(v).is_err());
        }
    }

    #[test]
    fn public_keys_carry_a_checked_xwing_key() {
        let pair = KeyPair::generate(&mut SeqRng(1)).unwrap();
        let dto = PublicKeysDto::from(&pair.public());
        assert_eq!(PublicKeys::try_from(&dto).unwrap(), pair.public());
        assert_eq!(PublicKeys::try_from(&dto).unwrap().suite(), Suite::XWing);
        let v = serde_json::to_value(&dto).unwrap();
        assert_eq!(v["xwing"]["key"].as_str().unwrap().len(), 1622);
        let old = PublicKeysDto { xwing: None, ..dto };
        assert!(serde_json::to_value(&old).unwrap().get("xwing").is_none());
        assert_eq!(PublicKeys::try_from(&old).unwrap().suite(), Suite::X25519);
        let other = PublicKeysDto::from(&KeyPair::generate(&mut SeqRng(2)).unwrap().public());
        let swapped = PublicKeysDto { xwing: other.xwing, ..dto };
        assert!(PublicKeys::try_from(&swapped).is_err());
    }

    #[test]
    fn machine_device_data_fits_authchads_limit() {
        let pair = KeyPair::generate(&mut SeqRng(1)).unwrap();
        let data = DeviceData {
            enc_key: pair.public().enc.0,
            client_info: "x".repeat(128),
            xwing: pair.public().xwing.as_ref().map(XWingKeyDto::from),
        };
        assert!(serde_json::to_string(&data).unwrap().len() <= 2048);
        let old: DeviceData =
            serde_json::from_str(r#"{"enc_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}"#).unwrap();
        assert!(old.xwing.is_none());
    }

    #[test]
    fn errors_have_one_shape() {
        let e = ErrorBody {
            error: "log_changed".into(),
            message: None,
            head: None,
            secret_id: None,
            limit: None,
            max: None,
            user_id: None,
        };
        assert_eq!(serde_json::to_string(&e).unwrap(), r#"{"error":"log_changed"}"#);
        let e = ErrorBody { head: Some(4), ..e };
        assert_eq!(serde_json::to_string(&e).unwrap(), r#"{"error":"log_changed","head":4}"#);
        let e = ErrorBody {
            error: "limit_reached".into(),
            head: None,
            limit: Some("envs_per_project".into()),
            max: Some(3),
            ..e
        };
        assert_eq!(
            serde_json::to_string(&e).unwrap(),
            r#"{"error":"limit_reached","limit":"envs_per_project","max":3}"#
        );
    }

    #[test]
    fn discovery_without_an_auth_path_has_the_default() {
        let v = serde_json::json!({ "issuer": "i", "api_base": "a", "web_app": "w", "device_authorization_endpoint": "d",
            "token_endpoint": "t", "verification_uri": "v", "protocol_versions": ["1"],
            "dpop_signing_alg_values_supported": [], "server_version": "0" });
        assert_eq!(serde_json::from_value::<Discovery<'_>>(v).unwrap().auth_path, AUTH_PATH);
    }

    #[test]
    fn append_request_defaults() {
        let r: AppendLogRequest = serde_json::from_str(r#"{"entries":[]}"#).unwrap();
        assert!(r.wraps.is_empty() && r.records.is_empty());
    }
}
