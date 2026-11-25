use std::borrow::Cow;

use auth_chad_e2ee::Envelope as IdentityEnvelope;
use secrets_core::id::{Device, Env, Id, Project, Secret, User};
use secrets_core::keys::{EncryptionPublic, PublicKeys, VerifyingKey};
use secrets_core::log::Access;
use secrets_core::log::SignedEntry;
use secrets_core::record::{HASH_LEN, Record, Writer};
use secrets_core::wrap::Sealed;
use serde::{Deserialize, Serialize};

pub const PROTOCOL_VERSION: &str = "1";

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct WrapDto {
    pub env_id: Id<Env>,
    pub epoch: u32,
    pub recipient: Writer,
    pub sealed: Sealed<32>,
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

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct PublicKeysDto {
    #[serde(with = "secrets_core::serde_b64::array")]
    pub sig_pub: [u8; 32],
    #[serde(with = "secrets_core::serde_b64::array")]
    pub enc_pub: [u8; 32],
}

impl From<&PublicKeys> for PublicKeysDto {
    fn from(k: &PublicKeys) -> Self {
        Self { sig_pub: k.sig.to_bytes(), enc_pub: k.enc.0 }
    }
}

impl TryFrom<&PublicKeysDto> for PublicKeys {
    type Error = secrets_core::Error;

    fn try_from(k: &PublicKeysDto) -> Result<Self, Self::Error> {
        Ok(Self { sig: VerifyingKey::from_bytes(&k.sig_pub)?, enc: EncryptionPublic(k.enc_pub) })
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct KeysResponse<'a> {
    pub keys: Cow<'a, [PublicKeysDto]>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Discovery<'a> {
    pub issuer: Cow<'a, str>,
    pub api_base: Cow<'a, str>,
    pub web_app: Cow<'a, str>,
    pub device_authorization_endpoint: Cow<'a, str>,
    pub token_endpoint: Cow<'a, str>,
    pub verification_uri: Cow<'a, str>,
    pub protocol_versions: Cow<'a, [Cow<'a, str>]>,
    pub dpop_signing_alg_values_supported: Cow<'a, [Cow<'a, str>]>,
    pub server_version: Cow<'a, str>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Problem<'a> {
    #[serde(rename = "type")]
    pub kind: Cow<'a, str>,
    pub title: Cow<'a, str>,
    pub status: u16,
    pub code: Cow<'a, str>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_id: Option<Id<Secret>>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct DeviceAuthorizationResponse {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: String,
    pub expires_in: u64,
    pub interval: u64,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: u64,
    pub scope: String,
    pub device_id: Id<Device>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_id: Option<Id<User>>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct OAuthErrorResponse {
    pub error: String,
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

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct DeviceRequestView {
    pub device_id: Id<Device>,
    pub device_name: String,
    pub scope: ScopeDto,
    pub fingerprint: String,
    pub keys: PublicKeysDto,
    pub client_info: String,
    pub created: u64,
    pub expires: u64,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum ApproveRequest {
    User { envelope: Sealed<64> },
    Machine { entries: Vec<SignedEntry>, wraps: Vec<WrapDto> },
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct MeKeysResponse {
    pub device_id: Id<Device>,
    pub device_name: String,
    pub user_id: Option<Id<User>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub envelope: Option<Sealed<64>>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ProjectsResponse<'a> {
    pub projects: Cow<'a, [Id<Project>]>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct SignupStartRequest {
    pub invite: String,
    pub handle: String,
    pub display_name: String,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct RegistrationOptionsDto {
    pub ceremony: String,
    #[serde(with = "secrets_core::serde_b64::array")]
    pub challenge: [u8; 32],
    pub user_id: Id<User>,
    pub user_name: String,
    pub display_name: String,
    pub rp_id: String,
    pub pub_key_cred_params: Vec<i64>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct CredentialDto {
    #[serde(with = "secrets_core::serde_b64")]
    pub id: Vec<u8>,
    #[serde(with = "secrets_core::serde_b64")]
    pub client_data_json: Vec<u8>,
    #[serde(with = "secrets_core::serde_b64")]
    pub attestation_object: Vec<u8>,
    pub envelope: IdentityEnvelope,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct SignupFinishRequest {
    pub ceremony: String,
    pub credential: CredentialDto,
    pub identity: PublicKeysDto,
    pub recovery_envelope: IdentityEnvelope,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct CeremonyDto {
    pub ceremony: String,
    #[serde(with = "secrets_core::serde_b64::array")]
    pub challenge: [u8; 32],
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct LoginFinishRequest {
    pub ceremony: String,
    #[serde(with = "secrets_core::serde_b64")]
    pub credential_id: Vec<u8>,
    #[serde(with = "secrets_core::serde_b64")]
    pub user_handle: Vec<u8>,
    #[serde(with = "secrets_core::serde_b64")]
    pub client_data_json: Vec<u8>,
    #[serde(with = "secrets_core::serde_b64")]
    pub authenticator_data: Vec<u8>,
    #[serde(with = "secrets_core::serde_b64")]
    pub signature: Vec<u8>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct UserDto {
    pub user_id: Id<User>,
    pub handle: String,
    pub display_name: String,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct MeResponse {
    #[serde(flatten)]
    pub user: UserDto,
    pub admin: bool,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct NewInviteResponse {
    pub token: String,
    pub expires: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct InviteDto {
    #[serde(with = "secrets_core::serde_b64::array")]
    pub id: [u8; 32],
    pub admin: bool,
    pub expires: u64,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct InvitesResponse {
    pub invites: Vec<InviteDto>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct PeopleResponse {
    pub people: Vec<UserDto>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct SessionResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: u64,
    pub user: UserDto,
    #[serde(with = "secrets_core::serde_b64")]
    pub credential_id: Vec<u8>,
    pub envelope: IdentityEnvelope,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct RenewResponse {
    pub access_token: String,
    pub expires_in: u64,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct RecoveryStartRequest {
    pub handle: String,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct RecoveryStartResponse {
    pub registration: RegistrationOptionsDto,
    pub envelope: IdentityEnvelope,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct RecoveryFinishRequest {
    pub ceremony: String,
    #[serde(with = "secrets_core::serde_b64::array")]
    pub signature: [u8; 64],
    pub credential: CredentialDto,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct AddPasskeyRequest {
    pub ceremony: String,
    pub credential: CredentialDto,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct PasskeyDto {
    #[serde(with = "secrets_core::serde_b64")]
    pub credential_id: Vec<u8>,
    pub created: u64,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct PasskeysResponse {
    pub passkeys: Vec<PasskeyDto>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct RecoveryEnvelopeRequest {
    pub envelope: IdentityEnvelope,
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
    pub assertion: LoginFinishRequest,
    pub identity: PublicKeysDto,
    #[serde(with = "secrets_core::serde_b64::array")]
    pub signature: [u8; 64],
    pub envelope: IdentityEnvelope,
    pub recovery_envelope: IdentityEnvelope,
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
pub struct AccountEventDto {
    pub id: String,
    pub time: u64,
    pub action: String,
    pub device_id: Option<Id<Device>>,
    pub target_device_id: Option<Id<Device>>,
    pub ip: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct AccountEventsResponse {
    pub events: Vec<AccountEventDto>,
    /// Ask for more with this.
    pub next: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct StepUpStartRequest {
    pub action: String,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct StepUpFinishRequest {
    pub action: String,
    pub assertion: LoginFinishRequest,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct DeviceDto {
    pub device_id: Id<Device>,
    pub device_name: String,
    pub fingerprint: String,
    pub created: u64,
    pub revoked: bool,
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

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn wrap_dto_json_shape() {
        let w = WrapDto {
            env_id: Id::from_bytes([1; 16]),
            epoch: 2,
            recipient: Writer::Device(Id::from_bytes([3; 16])),
            sealed: Sealed { enc: [4; 32], ciphertext: [5; 32], tag: [6; 16] },
        };
        let v = serde_json::to_value(w).unwrap();
        assert_eq!(v["recipient"]["kind"], "device");
        assert_eq!(v["epoch"], 2);
        assert_eq!(v["sealed"].as_str().unwrap().len(), 107);
        assert_eq!(serde_json::from_value::<WrapDto>(v).unwrap(), w);
    }

    #[test]
    fn sealed_rejects_wrong_length() {
        let v = serde_json::json!({ "env_id": Id::<Env>::from_bytes([1; 16]), "epoch": 1,
            "recipient": { "kind": "user", "id": "usr_00000000000000000000000000" }, "sealed": "AAAA" });
        assert!(serde_json::from_value::<WrapDto>(v).is_err());
    }

    #[test]
    fn problem_omits_empty_fields() {
        let p = Problem {
            kind: "t".into(),
            title: "x".into(),
            status: 409,
            code: "conflict".into(),
            head: None,
            secret_id: None,
        };
        assert_eq!(serde_json::to_string(&p).unwrap(), r#"{"type":"t","title":"x","status":409,"code":"conflict"}"#);
    }

    #[test]
    fn append_request_defaults() {
        let r: AppendLogRequest = serde_json::from_str(r#"{"entries":[]}"#).unwrap();
        assert!(r.wraps.is_empty() && r.records.is_empty());
    }
}
