use alloc::borrow::Cow;
use alloc::string::String;
use alloc::vec::Vec;

use rand_core::CryptoRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::encoding::{b64_decode, b64_decode_array, b64_encode, b64_encode_into};
use crate::id::{Device, Id};
use crate::keys::{Signature, SigningKey, VerifyingKey};
use crate::ports::{Clock, UnixTime};
use crate::{Error, JwtError};

pub const MAX_JWT_LEN: usize = 4096;
pub const DPOP_SKEW_SECS: u64 = 60;
pub const ASSERTION_MAX_LIFETIME_SECS: u64 = 300;
const JTI_LEN: usize = 16;

pub fn jwk_thumbprint(key: &VerifyingKey) -> [u8; 32] {
    let mut canonical = String::with_capacity(80);
    canonical.push_str(r#"{"crv":"Ed25519","kty":"OKP","x":""#);
    b64_encode_into(key.as_bytes(), &mut canonical);
    canonical.push_str(r#""}"#);
    Sha256::digest(canonical.as_bytes()).into()
}

pub fn access_token_hash(token: &str) -> String {
    b64_encode(&Sha256::digest(token.as_bytes()))
}

#[derive(Serialize, Deserialize)]
struct Jwk<'a> {
    #[serde(borrow)]
    kty: Cow<'a, str>,
    #[serde(borrow)]
    crv: Cow<'a, str>,
    #[serde(borrow)]
    x: Cow<'a, str>,
    #[serde(default, skip_serializing_if = "Option::is_none", borrow)]
    d: Option<Cow<'a, str>>,
}

#[derive(Serialize, Deserialize)]
struct Header<'a> {
    #[serde(borrow)]
    typ: Option<Cow<'a, str>>,
    #[serde(borrow)]
    alg: Cow<'a, str>,
    #[serde(default, skip_serializing_if = "Option::is_none", borrow)]
    jwk: Option<Jwk<'a>>,
}

#[derive(Serialize, Deserialize)]
struct DpopPayload<'a> {
    #[serde(borrow)]
    jti: Cow<'a, str>,
    #[serde(borrow)]
    htm: Cow<'a, str>,
    #[serde(borrow)]
    htu: Cow<'a, str>,
    iat: u64,
    #[serde(default, skip_serializing_if = "Option::is_none", borrow)]
    ath: Option<Cow<'a, str>>,
    #[serde(default, skip_serializing_if = "Option::is_none", borrow)]
    nonce: Option<Cow<'a, str>>,
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum Audience<'a> {
    #[serde(borrow)]
    One(Cow<'a, str>),
    #[serde(borrow)]
    Many(Vec<Cow<'a, str>>),
}

impl Audience<'_> {
    fn contains(&self, aud: &str) -> bool {
        match self {
            Self::One(a) => a == aud,
            Self::Many(list) => list.iter().any(|a| a == aud),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct AssertionPayload<'a> {
    #[serde(borrow)]
    iss: Cow<'a, str>,
    #[serde(borrow)]
    sub: Cow<'a, str>,
    #[serde(borrow)]
    aud: Audience<'a>,
    iat: u64,
    exp: u64,
    #[serde(borrow)]
    jti: Cow<'a, str>,
}

fn random_jti<R: CryptoRng + ?Sized>(rng: &mut R) -> String {
    let mut bytes = [0u8; JTI_LEN];
    rng.fill_bytes(&mut bytes);
    b64_encode(&bytes)
}

fn compact<H: Serialize, P: Serialize>(key: &SigningKey, header: &H, payload: &P) -> Result<String, Error> {
    let header = serde_json::to_vec(header).map_err(|_| Error::Serialize)?;
    let payload = serde_json::to_vec(payload).map_err(|_| Error::Serialize)?;
    let mut out = String::with_capacity(4 * (header.len() + payload.len() + 64) / 3 + 8);
    b64_encode_into(&header, &mut out);
    out.push('.');
    b64_encode_into(&payload, &mut out);
    let sig = key.sign_raw(out.as_bytes());
    out.push('.');
    b64_encode_into(&sig.0, &mut out);
    Ok(out)
}

struct Parts<'a> {
    signing_input: &'a str,
    header: Vec<u8>,
    payload: Vec<u8>,
    sig: Signature,
}

fn split(jwt: &str) -> Result<Parts<'_>, Error> {
    if jwt.len() > MAX_JWT_LEN {
        return Err(JwtError::Malformed.into());
    }
    let mut it = jwt.splitn(4, '.');
    let (Some(h), Some(p), Some(s), None) = (it.next(), it.next(), it.next(), it.next()) else {
        return Err(JwtError::Malformed.into());
    };
    let signing_input = jwt.get(..h.len() + 1 + p.len()).ok_or(JwtError::Malformed)?;
    let malformed = |_| Error::Jwt(JwtError::Malformed);
    Ok(Parts {
        signing_input,
        header: b64_decode(h).map_err(malformed)?,
        payload: b64_decode(p).map_err(malformed)?,
        sig: Signature(b64_decode_array(s).map_err(malformed)?),
    })
}

fn parse<'a, T: Deserialize<'a>>(bytes: &'a [u8]) -> Result<T, Error> {
    serde_json::from_slice(bytes).map_err(|_| JwtError::Malformed.into())
}

fn check(ok: bool, err: JwtError) -> Result<(), Error> {
    if ok { Ok(()) } else { Err(err.into()) }
}

#[derive(Clone, Copy, Debug)]
pub struct DpopRequest<'a> {
    pub htm: &'a str,
    pub htu: &'a str,
    pub access_token: Option<&'a str>,
    pub nonce: Option<&'a str>,
}

pub fn dpop_proof<R: CryptoRng + ?Sized, C: Clock>(
    rng: &mut R,
    clock: &C,
    key: &SigningKey,
    req: DpopRequest<'_>,
) -> Result<String, Error> {
    let x = b64_encode(key.verifying_key().as_bytes());
    let header = Header {
        typ: Some(Cow::Borrowed("dpop+jwt")),
        alg: Cow::Borrowed("EdDSA"),
        jwk: Some(Jwk { kty: Cow::Borrowed("OKP"), crv: Cow::Borrowed("Ed25519"), x: Cow::Owned(x), d: None }),
    };
    let payload = DpopPayload {
        jti: Cow::Owned(random_jti(rng)),
        htm: Cow::Borrowed(req.htm),
        htu: Cow::Borrowed(req.htu),
        iat: clock.now().0,
        ath: req.access_token.map(|t| Cow::Owned(access_token_hash(t))),
        nonce: req.nonce.map(Cow::Borrowed),
    };
    compact(key, &header, &payload)
}

#[derive(Clone, Copy, Debug)]
pub struct DpopPolicy<'a> {
    pub htm: &'a str,
    pub htu: &'a str,
    pub access_token: Option<&'a str>,
    pub nonces: &'a [&'a str],
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DpopProof {
    pub key: VerifyingKey,
    pub jkt: [u8; 32],
    pub jti: String,
    pub iat: UnixTime,
}

pub fn verify_dpop<C: Clock>(clock: &C, proof: &str, policy: DpopPolicy<'_>) -> Result<DpopProof, Error> {
    let parts = split(proof)?;
    let header: Header<'_> = parse(&parts.header)?;
    let jwk = header.jwk.ok_or(JwtError::UnsupportedHeader)?;
    check(
        header.typ.as_deref() == Some("dpop+jwt")
            && header.alg == "EdDSA"
            && jwk.kty == "OKP"
            && jwk.crv == "Ed25519"
            && jwk.d.is_none(),
        JwtError::UnsupportedHeader,
    )?;
    let key = VerifyingKey::from_bytes(&b64_decode_array(&jwk.x).map_err(|_| JwtError::UnsupportedHeader)?)?;
    key.verify_raw(parts.signing_input.as_bytes(), &parts.sig)?;
    let claims: DpopPayload<'_> = parse(&parts.payload)?;
    check(!claims.jti.is_empty() && claims.jti.len() <= 64, JwtError::Claims)?;
    check(claims.htm == policy.htm && claims.htu == policy.htu, JwtError::Claims)?;
    let now = clock.now().0;
    check(claims.iat.abs_diff(now) <= DPOP_SKEW_SECS, JwtError::Time)?;
    let ath_ok = match policy.access_token {
        Some(token) => claims.ath.as_deref() == Some(access_token_hash(token).as_str()),
        None => claims.ath.is_none(),
    };
    check(ath_ok, JwtError::AccessTokenHash)?;
    if !policy.nonces.is_empty() {
        check(claims.nonce.as_deref().is_some_and(|n| policy.nonces.contains(&n)), JwtError::Nonce)?;
    }
    Ok(DpopProof { jkt: jwk_thumbprint(&key), key, jti: claims.jti.into_owned(), iat: UnixTime(claims.iat) })
}

pub fn bearer_assertion<R: CryptoRng + ?Sized, C: Clock>(
    rng: &mut R,
    clock: &C,
    key: &SigningKey,
    device: &Id<Device>,
    audience: &str,
) -> Result<String, Error> {
    let id = device.encode();
    let iat = clock.now().0;
    let header = Header { typ: Some(Cow::Borrowed("JWT")), alg: Cow::Borrowed("EdDSA"), jwk: None };
    let payload = AssertionPayload {
        iss: Cow::Borrowed(id.as_str()),
        sub: Cow::Borrowed(id.as_str()),
        aud: Audience::One(Cow::Borrowed(audience)),
        iat,
        exp: iat.saturating_add(ASSERTION_MAX_LIFETIME_SECS),
        jti: Cow::Owned(random_jti(rng)),
    };
    compact(key, &header, &payload)
}

pub fn assertion_issuer(assertion: &str) -> Result<Id<Device>, Error> {
    let parts = split(assertion)?;
    let claims: AssertionPayload<'_> = parse(&parts.payload)?;
    Id::parse(&claims.iss).map_err(|_| JwtError::Claims.into())
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Assertion {
    pub device: Id<Device>,
    pub jti: String,
    pub exp: UnixTime,
}

pub fn verify_assertion<C: Clock>(
    clock: &C,
    assertion: &str,
    key: &VerifyingKey,
    device: &Id<Device>,
    audience: &str,
) -> Result<Assertion, Error> {
    let parts = split(assertion)?;
    let header: Header<'_> = parse(&parts.header)?;
    check(header.alg == "EdDSA" && header.jwk.is_none(), JwtError::UnsupportedHeader)?;
    check(header.typ.as_deref().is_none_or(|t| t == "JWT"), JwtError::UnsupportedHeader)?;
    key.verify_raw(parts.signing_input.as_bytes(), &parts.sig)?;
    let claims: AssertionPayload<'_> = parse(&parts.payload)?;
    let id = device.encode();
    check(claims.iss == id.as_str() && claims.sub == id.as_str(), JwtError::Claims)?;
    check(claims.aud.contains(audience), JwtError::Claims)?;
    check(!claims.jti.is_empty() && claims.jti.len() <= 64, JwtError::Claims)?;
    let now = clock.now().0;
    let lifetime_ok = claims.exp > claims.iat && claims.exp - claims.iat <= ASSERTION_MAX_LIFETIME_SECS;
    check(lifetime_ok && claims.iat <= now.saturating_add(DPOP_SKEW_SECS) && now < claims.exp, JwtError::Time)?;
    Ok(Assertion { device: *device, jti: claims.jti.into_owned(), exp: UnixTime(claims.exp) })
}

#[cfg(test)]
mod tests;
