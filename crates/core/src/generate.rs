use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use rand_core::CryptoRng;
use zeroize::Zeroizing;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Password,
    Token,
    Signing,
    Key,
    Url,
    Ed25519,
    P256,
    Wireguard,
    Totp,
    RailsMasterKey,
    RailsSecretKeyBase,
    Laravel,
    Django,
    Phoenix,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Encoding {
    Base64url,
    Base64,
    Hex,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum KeyFormat {
    Pem,
    Jwk,
}

#[derive(Clone, Copy, Default, Debug)]
pub struct Options<'a> {
    pub length: Option<u16>,
    pub encoding: Option<Encoding>,
    pub format: Option<KeyFormat>,
    pub url: Option<&'a str>,
}

pub struct Generated {
    pub value: Zeroizing<String>,
    pub public: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, thiserror::Error)]
pub enum GenerateError {
    #[error("the length must be between {0} and {1}")]
    Length(u16, u16),
    #[error("this kind does not take the option {0}")]
    Option(&'static str),
    #[error("the kind url needs a template such as postgres://app@db.example.com:5432/app")]
    NoUrl,
    #[error("the template must be scheme://user@host with no password")]
    Url,
}

impl Kind {
    pub const ALL: [Self; 14] = [
        Self::Password,
        Self::Token,
        Self::Signing,
        Self::Key,
        Self::Url,
        Self::Ed25519,
        Self::P256,
        Self::Wireguard,
        Self::Totp,
        Self::RailsMasterKey,
        Self::RailsSecretKeyBase,
        Self::Laravel,
        Self::Django,
        Self::Phoenix,
    ];

    pub const fn id(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::Token => "token",
            Self::Signing => "signing",
            Self::Key => "key",
            Self::Url => "url",
            Self::Ed25519 => "ed25519",
            Self::P256 => "p256",
            Self::Wireguard => "wireguard",
            Self::Totp => "totp",
            Self::RailsMasterKey => "rails-master-key",
            Self::RailsSecretKeyBase => "rails-secret-key-base",
            Self::Laravel => "laravel",
            Self::Django => "django",
            Self::Phoenix => "phoenix",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Password => "Password",
            Self::Token => "API token",
            Self::Signing => "Signing secret (JWT HS256, webhooks, cookies)",
            Self::Key => "Encryption key (AES-256, ChaCha20)",
            Self::Url => "Connection string with a new password",
            Self::Ed25519 => "Ed25519 key pair (JWT EdDSA, signatures)",
            Self::P256 => "P-256 key pair (JWT ES256, web push)",
            Self::Wireguard => "WireGuard key pair",
            Self::Totp => "TOTP seed",
            Self::RailsMasterKey => "Rails master key",
            Self::RailsSecretKeyBase => "Rails secret_key_base",
            Self::Laravel => "Laravel APP_KEY",
            Self::Django => "Django SECRET_KEY",
            Self::Phoenix => "Phoenix SECRET_KEY_BASE",
        }
    }

    pub const fn common(self) -> bool {
        matches!(self, Self::Password | Self::Token | Self::Signing | Self::Key | Self::Url | Self::Ed25519)
    }

    pub const fn pair(self) -> bool {
        matches!(self, Self::Ed25519 | Self::P256 | Self::Wireguard)
    }

    pub const fn length(self) -> Option<(u16, u16, u16)> {
        match self {
            Self::Password | Self::Url | Self::Token => Some((32, 16, 1024)),
            Self::Signing => Some((64, 32, 1024)),
            _ => None,
        }
    }

    pub const fn encodings(self) -> bool {
        matches!(self, Self::Token | Self::Signing | Self::Key)
    }

    pub const fn formats(self) -> bool {
        matches!(self, Self::Ed25519 | Self::P256)
    }

    pub fn parse(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.id() == id)
    }
}

impl Encoding {
    pub const ALL: [Self; 3] = [Self::Base64url, Self::Base64, Self::Hex];

    pub const fn id(self) -> &'static str {
        match self {
            Self::Base64url => "base64url",
            Self::Base64 => "base64",
            Self::Hex => "hex",
        }
    }

    pub fn parse(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|e| e.id() == id)
    }
}

impl KeyFormat {
    pub const ALL: [Self; 2] = [Self::Pem, Self::Jwk];

    pub const fn id(self) -> &'static str {
        match self {
            Self::Pem => "pem",
            Self::Jwk => "jwk",
        }
    }

    pub fn parse(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|f| f.id() == id)
    }
}

const ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const DJANGO: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*(-_=+)";

pub fn generate<R: CryptoRng + ?Sized>(
    kind: Kind,
    options: &Options<'_>,
    rng: &mut R,
) -> Result<Generated, GenerateError> {
    check(kind, options)?;
    let length = match (kind.length(), options.length) {
        (Some((_, min, max)), Some(n)) if !(min..=max).contains(&n) => return Err(GenerateError::Length(min, max)),
        (Some((default, ..)), n) => usize::from(n.unwrap_or(default)),
        (None, _) => 0,
    };
    let format = options.format.unwrap_or(KeyFormat::Pem);
    let secret = |value: Zeroizing<String>| Generated { value, public: None };
    Ok(match kind {
        Kind::Password => secret(pick(ALNUM, length, rng)),
        Kind::Token | Kind::Signing => {
            secret(encode(&bytes(length, rng), options.encoding.unwrap_or(Encoding::Base64url)))
        }
        Kind::Key => secret(encode(&bytes(32, rng), options.encoding.unwrap_or(Encoding::Base64))),
        Kind::Url => secret(with_password(options.url.ok_or(GenerateError::NoUrl)?, &pick(ALNUM, length, rng))?),
        Kind::Ed25519 => ed25519(&seed(rng), format),
        Kind::P256 => p256(rng, format),
        Kind::Wireguard => wireguard(seed(rng)),
        Kind::Totp => secret(Zeroizing::new(base32(&bytes(20, rng)))),
        Kind::RailsMasterKey => secret(encode(&bytes(16, rng), Encoding::Hex)),
        Kind::RailsSecretKeyBase => secret(encode(&bytes(64, rng), Encoding::Hex)),
        Kind::Laravel => secret(Zeroizing::new(format!("base64:{}", *encode(&bytes(32, rng), Encoding::Base64)))),
        Kind::Django => secret(pick(DJANGO, 50, rng)),
        Kind::Phoenix => {
            let mut value = Zeroizing::new(STANDARD_NO_PAD.encode(&*bytes(64, rng)));
            value.truncate(64);
            secret(value)
        }
    })
}

fn check(kind: Kind, options: &Options<'_>) -> Result<(), GenerateError> {
    if options.length.is_some() && kind.length().is_none() {
        return Err(GenerateError::Option("length"));
    }
    if options.encoding.is_some() && !kind.encodings() {
        return Err(GenerateError::Option("encoding"));
    }
    if options.format.is_some() && !kind.formats() {
        return Err(GenerateError::Option("format"));
    }
    if options.url.is_some() && kind != Kind::Url {
        return Err(GenerateError::Option("url"));
    }
    Ok(())
}

fn bytes<R: CryptoRng + ?Sized>(n: usize, rng: &mut R) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(alloc::vec![0u8; n]);
    rng.fill_bytes(&mut out);
    out
}

fn seed<R: CryptoRng + ?Sized>(rng: &mut R) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(out.as_mut());
    out
}

fn pick<R: CryptoRng + ?Sized>(alphabet: &[u8], n: usize, rng: &mut R) -> Zeroizing<String> {
    let limit = 256 - 256 % alphabet.len();
    let mut out = Zeroizing::new(String::with_capacity(n));
    while out.len() < n {
        let pool = bytes(64, rng);
        for b in pool.iter().map(|b| usize::from(*b)).filter(|b| *b < limit) {
            if out.len() < n {
                out.extend(alphabet.get(b % alphabet.len()).map(|c| char::from(*c)));
            }
        }
    }
    out
}

fn encode(input: &[u8], encoding: Encoding) -> Zeroizing<String> {
    Zeroizing::new(match encoding {
        Encoding::Base64url => URL_SAFE_NO_PAD.encode(input),
        Encoding::Base64 => STANDARD.encode(input),
        Encoding::Hex => {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            input
                .iter()
                .flat_map(|b| [b >> 4, b & 0x0f])
                .filter_map(|n| HEX.get(usize::from(n)))
                .map(|c| char::from(*c))
                .collect()
        }
    })
}

fn base32(input: &[u8]) -> String {
    const ABC: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::with_capacity(input.len().div_ceil(5) * 8);
    for chunk in input.chunks(5) {
        let mut block = [0u8; 5];
        block.iter_mut().zip(chunk).for_each(|(b, c)| *b = *c);
        let bits = block.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b));
        let chars = (chunk.len() * 8).div_ceil(5);
        (0..chars).for_each(|i| out.extend(ABC.get(((bits >> (35 - 5 * i)) & 31) as usize).map(|c| char::from(*c))));
    }
    out
}

fn with_password(template: &str, password: &str) -> Result<Zeroizing<String>, GenerateError> {
    let (scheme, rest) = template.split_once("://").ok_or(GenerateError::Url)?;
    let scheme_ok = scheme.bytes().next().is_some_and(|b| b.is_ascii_alphabetic())
        && scheme.bytes().all(|b| b.is_ascii_alphanumeric() || b"+.-".contains(&b));
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    let (user, host) = authority.split_once('@').ok_or(GenerateError::Url)?;
    let user_ok = !user.is_empty() && !user.contains(':');
    let host_ok = !host.is_empty() && !host.contains('@') && !host.starts_with(':');
    if !(scheme_ok && user_ok && host_ok) || template.chars().any(char::is_whitespace) {
        return Err(GenerateError::Url);
    }
    Ok(Zeroizing::new(format!("{scheme}://{user}:{password}@{host}{tail}")))
}

const ED25519_PKCS8: [u8; 16] =
    [0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];
const ED25519_SPKI: [u8; 12] = [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
const P256_ALG: [u8; 21] = [
    0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03,
    0x01, 0x07,
];

fn ed25519(seed: &[u8; 32], format: KeyFormat) -> Generated {
    let public = ed25519_dalek::SigningKey::from_bytes(seed).verifying_key().to_bytes();
    match format {
        KeyFormat::Pem => {
            let mut der = Zeroizing::new(Vec::with_capacity(48));
            der.extend_from_slice(&ED25519_PKCS8);
            der.extend_from_slice(seed);
            let spki = [ED25519_SPKI.as_slice(), &public].concat();
            Generated { value: pem("PRIVATE KEY", &der), public: Some(String::from(&*pem("PUBLIC KEY", &spki))) }
        }
        KeyFormat::Jwk => {
            let x = URL_SAFE_NO_PAD.encode(public);
            let d = Zeroizing::new(URL_SAFE_NO_PAD.encode(seed));
            Generated {
                value: Zeroizing::new(format!(r#"{{"crv":"Ed25519","d":"{}","kty":"OKP","x":"{x}"}}"#, *d)),
                public: Some(format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#)),
            }
        }
    }
}

fn p256<R: CryptoRng + ?Sized>(rng: &mut R, format: KeyFormat) -> Generated {
    loop {
        let d = seed(rng);
        if let Ok(key) = p256::ecdsa::SigningKey::from_slice(d.as_ref()) {
            return p256_pair(&d, &key, format);
        }
    }
}

fn p256_pair(d: &[u8; 32], key: &p256::ecdsa::SigningKey, format: KeyFormat) -> Generated {
    let point = key.verifying_key().to_sec1_point(false);
    let point = point.as_bytes();
    match format {
        KeyFormat::Pem => {
            let mut der = Zeroizing::new(Vec::with_capacity(138));
            der.extend_from_slice(&[0x30, 0x81, 0x87, 0x02, 0x01, 0x00]);
            der.extend_from_slice(&P256_ALG);
            der.extend_from_slice(&[0x04, 0x6d, 0x30, 0x6b, 0x02, 0x01, 0x01, 0x04, 0x20]);
            der.extend_from_slice(d);
            der.extend_from_slice(&[0xa1, 0x44, 0x03, 0x42, 0x00]);
            der.extend_from_slice(point);
            let spki = [&[0x30, 0x59][..], &P256_ALG, &[0x03, 0x42, 0x00], point].concat();
            Generated { value: pem("PRIVATE KEY", &der), public: Some(String::from(&*pem("PUBLIC KEY", &spki))) }
        }
        KeyFormat::Jwk => {
            let (x, y) = point.get(1..).unwrap_or_default().split_at(32.min(point.len().saturating_sub(1)));
            let (x, y) = (URL_SAFE_NO_PAD.encode(x), URL_SAFE_NO_PAD.encode(y));
            let d = Zeroizing::new(URL_SAFE_NO_PAD.encode(d));
            Generated {
                value: Zeroizing::new(format!(r#"{{"crv":"P-256","d":"{}","kty":"EC","x":"{x}","y":"{y}"}}"#, *d)),
                public: Some(format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#)),
            }
        }
    }
}

fn wireguard(mut key: Zeroizing<[u8; 32]>) -> Generated {
    if let Some(b) = key.first_mut() {
        *b &= 0xf8;
    }
    if let Some(b) = key.last_mut() {
        *b = (*b & 0x7f) | 0x40;
    }
    let secret = x25519_dalek::StaticSecret::from(*key);
    let public = x25519_dalek::PublicKey::from(&secret);
    Generated { value: encode(key.as_ref(), Encoding::Base64), public: Some(STANDARD.encode(public.as_bytes())) }
}

fn pem(label: &str, der: &[u8]) -> Zeroizing<String> {
    let body = Zeroizing::new(STANDARD.encode(der));
    let mut out = Zeroizing::new(format!("-----BEGIN {label}-----\n"));
    for line in body.as_bytes().chunks(64) {
        out.extend(line.iter().map(|b| char::from(*b)));
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::SeqRng;
    use proptest::prelude::*;

    fn run(kind: Kind, options: &Options<'_>) -> Generated {
        generate(kind, options, &mut SeqRng(1)).unwrap()
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    fn der(pem: &str) -> Vec<u8> {
        STANDARD.decode(pem.lines().filter(|l| !l.starts_with("-----")).collect::<String>()).unwrap()
    }

    #[test]
    fn ids_round_trip() {
        for kind in Kind::ALL {
            assert_eq!(Kind::parse(kind.id()), Some(kind));
        }
        for e in Encoding::ALL {
            assert_eq!(Encoding::parse(e.id()), Some(e));
        }
        for f in KeyFormat::ALL {
            assert_eq!(KeyFormat::parse(f.id()), Some(f));
        }
        assert_eq!(Kind::parse("alnum"), None);
        assert_eq!(Kind::ALL.iter().filter(|k| k.common()).count(), 6);
    }

    #[test]
    fn every_kind_makes_a_value_and_keys_have_a_public_half() {
        for kind in Kind::ALL {
            let options = Options {
                url: (kind == Kind::Url).then_some("postgres://app@db.example.com/app"),
                ..Options::default()
            };
            let out = run(kind, &options);
            assert!(!out.value.is_empty(), "{kind:?}");
            assert_eq!(out.public.is_some(), kind.pair(), "{kind:?}");
        }
    }

    #[test]
    fn default_sizes() {
        let len = |kind| run(kind, &Options::default()).value.len();
        assert_eq!(len(Kind::Password), 32);
        assert_eq!(len(Kind::Token), 43);
        assert_eq!(len(Kind::Signing), 86);
        assert_eq!(len(Kind::Key), 44);
        let url = run(Kind::Key, &Options { encoding: Some(Encoding::Base64url), ..Options::default() }).value;
        assert_eq!((url.len(), URL_SAFE_NO_PAD.decode(url.as_bytes()).unwrap().len()), (43, 32));
        assert_eq!(len(Kind::Totp), 32);
        assert_eq!(len(Kind::RailsMasterKey), 32);
        assert_eq!(len(Kind::RailsSecretKeyBase), 128);
        assert_eq!(len(Kind::Django), 50);
        assert_eq!(len(Kind::Phoenix), 64);
        let laravel = run(Kind::Laravel, &Options::default()).value;
        assert!(laravel.starts_with("base64:"));
        assert_eq!(STANDARD.decode(&laravel[7..]).unwrap().len(), 32);
    }

    #[test]
    fn alphabets() {
        let password = run(Kind::Password, &Options { length: Some(500), ..Options::default() }).value;
        assert!(password.bytes().all(|b| ALNUM.contains(&b)));
        let django = run(Kind::Django, &Options::default()).value;
        assert!(django.bytes().all(|b| DJANGO.contains(&b)));
        let hexed =
            run(Kind::Token, &Options { encoding: Some(Encoding::Hex), length: Some(16), ..Options::default() }).value;
        assert_eq!(hexed.len(), 32);
        assert!(hexed.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
        let totp = run(Kind::Totp, &Options::default()).value;
        assert!(totp.bytes().all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b)));
    }

    #[test]
    fn base32_matches_rfc_4648() {
        assert_eq!(base32(b"foobar"), "MZXW6YTBOI");
        assert_eq!(base32(b"fooba"), "MZXW6YTB");
        assert_eq!(base32(b"f"), "MY");
    }

    #[test]
    fn values_differ() {
        let mut rng = SeqRng(0);
        let a = generate(Kind::Token, &Options::default(), &mut rng).unwrap().value;
        let b = generate(Kind::Token, &Options::default(), &mut rng).unwrap().value;
        assert_ne!(a, b);
    }

    #[test]
    fn options_that_do_not_apply_are_refused() {
        let err = |kind, options: Options<'_>| generate(kind, &options, &mut SeqRng(0)).err();
        assert_eq!(
            err(Kind::Key, Options { length: Some(32), ..Options::default() }),
            Some(GenerateError::Option("length"))
        );
        assert_eq!(
            err(Kind::Password, Options { encoding: Some(Encoding::Hex), ..Options::default() }),
            Some(GenerateError::Option("encoding"))
        );
        assert_eq!(
            err(Kind::Wireguard, Options { format: Some(KeyFormat::Jwk), ..Options::default() }),
            Some(GenerateError::Option("format"))
        );
        assert_eq!(
            err(Kind::Password, Options { url: Some("x://a@b"), ..Options::default() }),
            Some(GenerateError::Option("url"))
        );
        assert_eq!(err(Kind::Url, Options::default()), Some(GenerateError::NoUrl));
        assert_eq!(
            err(Kind::Password, Options { length: Some(15), ..Options::default() }),
            Some(GenerateError::Length(16, 1024))
        );
        assert_eq!(
            err(Kind::Signing, Options { length: Some(31), ..Options::default() }),
            Some(GenerateError::Length(32, 1024))
        );
        assert_eq!(
            err(Kind::Token, Options { length: Some(1025), ..Options::default() }),
            Some(GenerateError::Length(16, 1024))
        );
    }

    #[test]
    fn connection_strings() {
        let pw = "Abc123";
        let ok = |t| with_password(t, pw).map(|s| String::from(&*s));
        assert_eq!(
            ok("postgres://app@db.example.com:5432/shop?sslmode=verify-full").unwrap(),
            "postgres://app:Abc123@db.example.com:5432/shop?sslmode=verify-full"
        );
        assert_eq!(ok("redis://default@cache.example.com").unwrap(), "redis://default:Abc123@cache.example.com");
        assert_eq!(
            ok("mongodb+srv://app@cluster.example.com/db").unwrap(),
            "mongodb+srv://app:Abc123@cluster.example.com/db"
        );
        for bad in [
            "db.example.com",
            "postgres://db.example.com/app",
            "postgres://app:old@db.example.com",
            "postgres://@db.example.com",
            "postgres://app@",
            "postgres://app@:5432",
            "://app@db",
            "1x://app@db",
            "postgres://app@db.example.com/a b",
            "postgres://a@b@db.example.com",
        ] {
            assert_eq!(ok(bad), Err(GenerateError::Url), "{bad}");
        }
    }

    #[test]
    fn ed25519_matches_rfc_8032() {
        let seed: [u8; 32] =
            hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60").try_into().unwrap();
        let out = ed25519(&seed, KeyFormat::Pem);
        assert_eq!(der(&out.value), [ED25519_PKCS8.as_slice(), &seed].concat());
        let public = hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        assert_eq!(der(out.public.as_deref().unwrap()), [ED25519_SPKI.as_slice(), &public].concat());
        let jwk = ed25519(&seed, KeyFormat::Jwk);
        assert_eq!(
            jwk.public.unwrap(),
            r#"{"crv":"Ed25519","kty":"OKP","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#
        );
        assert!(jwk.value.contains(r#""d":"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A""#));
    }

    #[test]
    fn p256_pem_and_jwk_share_one_key() {
        let d = [7u8; 32];
        let key = p256::ecdsa::SigningKey::from_slice(&d).unwrap();
        let pem_pair = p256_pair(&d, &key, KeyFormat::Pem);
        let private = der(&pem_pair.value);
        let public = der(pem_pair.public.as_deref().unwrap());
        assert_eq!(private.len(), 138);
        assert_eq!(public.len(), 91);
        assert_eq!(&private[private.len() - 65..], &public[26..]);
        assert_eq!(&private[36..68], &d);
        assert_eq!(public[26], 4);
        let jwk = p256_pair(&d, &key, KeyFormat::Jwk);
        let x = URL_SAFE_NO_PAD.encode(&public[27..59]);
        let y = URL_SAFE_NO_PAD.encode(&public[59..91]);
        assert_eq!(jwk.public.unwrap(), format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#));
    }

    #[test]
    fn p256_pem_matches_openssl() {
        let d = [7u8; 32];
        let out = p256_pair(&d, &p256::ecdsa::SigningKey::from_slice(&d).unwrap(), KeyFormat::Pem);
        assert_eq!(
            &*out.value,
            "-----BEGIN PRIVATE KEY-----\n\
             MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgBwcHBwcHBwcHBwcH\n\
             BwcHBwcHBwcHBwcHBwcHBwcHBwehRANCAAQeGFMv1HVMAvMEHZx1zrM7g//YGsfO\n\
             T+iCzLHJi8WJbqRsMRxOL/QN2Wo2U+bkVEXTLf5Ibs7XXHqQxqGIgcCj\n\
             -----END PRIVATE KEY-----\n"
        );
        assert_eq!(
            out.public.unwrap(),
            "-----BEGIN PUBLIC KEY-----\n\
             MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEHhhTL9R1TALzBB2cdc6zO4P/2BrH\n\
             zk/ogsyxyYvFiW6kbDEcTi/0DdlqNlPm5FRF0y3+SG7O11x6kMahiIHAow==\n\
             -----END PUBLIC KEY-----\n"
        );
    }

    #[test]
    fn wireguard_matches_rfc_7748() {
        let private: [u8; 32] =
            hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a").try_into().unwrap();
        let out = wireguard(Zeroizing::new(private));
        assert_eq!(
            STANDARD.decode(out.public.unwrap()).unwrap(),
            hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        );
        let clamped = STANDARD.decode(&*out.value).unwrap();
        assert_eq!(clamped[0] & 7, 0);
        assert_eq!(clamped[31] & 0xc0, 0x40);
    }

    #[test]
    fn pem_lines_are_64_characters() {
        let out = run(Kind::P256, &Options::default());
        let lines: Vec<&str> = out.value.lines().collect();
        assert_eq!(lines.first(), Some(&"-----BEGIN PRIVATE KEY-----"));
        assert_eq!(lines.last(), Some(&"-----END PRIVATE KEY-----"));
        assert!(lines[1..lines.len() - 1].iter().all(|l| l.len() <= 64));
    }

    proptest! {
        #[test]
        fn templates_never_panic(t in ".{0,64}") {
            let _ = with_password(&t, "pw");
        }

        #[test]
        fn valid_templates_keep_their_parts(user in "[a-z][a-z0-9_]{0,15}", host in "[a-z][a-z0-9.-]{0,30}(:[0-9]{1,5})?", path in "(/[a-z0-9]{0,10})?") {
            let out = with_password(&format!("postgres://{user}@{host}{path}"), "pw").unwrap();
            prop_assert_eq!(&*out, &format!("postgres://{user}:pw@{host}{path}"));
        }
    }
}
