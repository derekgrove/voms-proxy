//! Discovery, decryption, and loading of user X.509 end-entity certificates and RSA private keys.
//!
//! Supports standard PEM credential pairs (`usercert.pem` and `userkey.pem`) as well as PKCS #12
//! bundles (`.p12`), implemented directly from RFC 8018 (PBES2/PBKDF2), RFC 7292 (PKCS #12,
//! Appendices B and C), RFC 5958 (PKCS #8), and RFC 8017 (PKCS #1 RSA keys).
//!
//! # Limitations
//!
//! - Only RSA private keys of at least 2048 bits are supported.
//! - Legacy OpenSSL PEM encryption (`Proc-Type: 4,ENCRYPTED`) and PKCS #12 files encrypted with
//!   RC2 or RC4 are rejected with diagnostic `openssl` conversion commands.
//! - Private key buffers owned directly by this module are zeroized on drop; copies passed to
//!   `rustls`, `stdin` I/O buffers, and the `String` returned by [`passphrase`] are not managed
//!   by this crate.

use crate::der::{expect, wrap, INTEGER, OBJECT, OCTETS, SEQUENCE};
use crate::{der, pem, Loaded};
use ring::signature::RsaKeyPair;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};

/// ASN.1 OBJECT IDENTIFIER content bytes for supported encryption, derivation, and PKCS #12 types.
const PBES2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d];
const PBKDF2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c];
const HMAC: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02];
const TRIPLE_DES: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x03, 0x07];
const AES_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01];
const PKCS12_PBE: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01];
const DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
const ENCRYPTED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x06];
const BAG: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01];
const X509: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x16, 0x01];
/// Diagnostic suffix for unsupported legacy PKCS #12 RC2/RC4 ciphers.
const OLD_CIPHERS: &str = "encrypted with RC2 or RC4, which this does not read";
/// Upper bound on key-derivation iteration counts to prevent denial-of-service on crafted inputs.
const MOST_ROUNDS: u32 = 10_000_000;

/// A UTF-8 passphrase stored in a zeroizing buffer that redacts itself in `Debug` output.
pub struct Passphrase(zeroize::Zeroizing<String>);

impl Passphrase {
    /// Wraps a `String` so its underlying bytes are zeroized on drop.
    pub fn new(value: String) -> Self {
        Self(zeroize::Zeroizing::new(value))
    }

    /// Returns the passphrase as a string slice.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl std::ops::Deref for Passphrase {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.0.as_str()
    }
}

impl AsRef<str> for Passphrase {
    fn as_ref(&self) -> &str {
        self.0.as_str()
    }
}

impl From<String> for Passphrase {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<&str> for Passphrase {
    fn from(value: &str) -> Self {
        Self::new(value.to_owned())
    }
}

impl std::fmt::Debug for Passphrase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Passphrase([REDACTED])")
    }
}

/// A decrypted user X.509 certificate chain and its matching RSA private key.
pub struct User {
    /// End-entity (or proxy) certificate in DER format.
    pub certificate: Vec<u8>,
    /// Additional issuer certificates following `certificate` in its source PEM file, if any.
    pub above: Vec<Vec<u8>>,
    /// Decrypted private key in PKCS #8 DER format; zeroized on drop.
    key: Vec<u8>,
}

impl std::fmt::Debug for User {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("User")
            .field("certificate_len", &self.certificate.len())
            .field("above_len", &self.above.len())
            .field("key", &"[REDACTED]")
            .finish()
    }
}

impl Drop for User {
    fn drop(&mut self) {
        crate::wipe(&mut self.key);
    }
}

impl User {
    /// Converts these credentials into a [`Loaded`] bundle suitable for TLS client authentication.
    pub fn loaded(&self) -> Loaded {
        Loaded {
            chain: std::iter::once(&self.certificate)
                .chain(&self.above)
                .map(|held| CertificateDer::from(held.clone()))
                .collect(),
            key: PrivateKeyDer::Pkcs8(self.key.clone().into()),
        }
    }

    /// Constructs a `ring` RSA signing key pair from the stored PKCS #8 private key.
    pub(crate) fn signer(&self) -> Result<RsaKeyPair, String> {
        RsaKeyPair::from_pkcs8(&self.key).map_err(|_| unusable_key())
    }
}

/// On-disk source of a user's X.509 certificate and private key.
#[derive(Clone, Debug, PartialEq)]
pub enum Source {
    /// Separate PEM-encoded certificate and private key files.
    Pem { certificate: PathBuf, key: PathBuf },
    /// Single PKCS #12 (`.p12`) archive containing both certificate and private key.
    P12(PathBuf),
}

impl Source {
    /// Locates user credentials according to standard grid conventions: explicit `certificate`/`key`
    /// paths (e.g., from `X509_USER_CERT` and `X509_USER_KEY`), otherwise `usercert.pem` and
    /// `userkey.pem` inside `globus` (typically `~/.globus`), otherwise `usercred.p12`, or a unique
    /// `.p12` file in `globus`.
    pub fn find(
        globus: &Path,
        certificate: Option<String>,
        key: Option<String>,
    ) -> Result<Self, String> {
        let named = |path: Option<String>| {
            let path = path.filter(|path| !path.trim().is_empty());
            path.map(|path| PathBuf::from(path.trim()))
        };
        let (certificate, key) = (named(certificate), named(key));
        if let Some(certificate) = &certificate {
            if certificate
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("p12"))
            {
                return Ok(Source::P12(certificate.clone()));
            }
        }
        if certificate.is_some() || key.is_some() {
            return Ok(Source::Pem {
                certificate: certificate.unwrap_or_else(|| globus.join("usercert.pem")),
                key: key.unwrap_or_else(|| globus.join("userkey.pem")),
            });
        }
        let (certificate, key) = (globus.join("usercert.pem"), globus.join("userkey.pem"));
        if certificate.exists() && key.exists() {
            return Ok(Source::Pem { certificate, key });
        }
        if globus.join("usercred.p12").exists() {
            return Ok(Source::P12(globus.join("usercred.p12")));
        }
        let mut bundles: Vec<PathBuf> = std::fs::read_dir(globus)
            .into_iter()
            .flatten()
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| {
                path.extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("p12"))
            })
            .collect();
        bundles.sort();
        let shown = globus.display();
        match bundles.len() {
            1 => Ok(Source::P12(bundles.remove(0))),
            0 => Err(format!(
                "No grid certificate was found: {shown} holds neither usercert.pem with userkey.pem \
                 nor a .p12 file. Get a certificate from your certificate authority (for example, the \
                 CERN CA at https://ca.cern.ch), save it in {shown}, and run chmod 600 on it."
            )),
            _ => Err(format!(
                "{shown} holds several .p12 files ({}); rename the one to use usercred.p12.",
                bundles.iter().filter_map(|p| p.file_name()?.to_str()).collect::<Vec<_>>().join(", ")
            )),
        }
    }

    /// Returns the path of the file containing the private key.
    pub fn key(&self) -> &Path {
        match self {
            Source::Pem { key, .. } => key,
            Source::P12(path) => path,
        }
    }

    /// Verifies on Unix that the private key file is a regular file owned by the effective UID
    /// and is not group- or world-accessible (`mode & 0o077 == 0`).
    pub fn private(&self) -> Result<(), String> {
        let path = self.key();
        let held = std::fs::metadata(path)
            .map_err(|error| format!("{} cannot be read: {error}", path.display()))?;
        if !held.is_file() {
            return Err(format!("{} is not an ordinary file", path.display()));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if crate::user().is_some_and(|uid| uid != held.uid()) {
                return Err(format!(
                    "{} holds a private key not owned by your account",
                    path.display()
                ));
            }
            if held.mode() & 0o077 != 0 {
                return Err(format!(
                    "{0} holds your private key, and other accounts on this machine can read it. \
                     Make it yours alone with: chmod 600 {0}",
                    path.display()
                ));
            }
        }
        Ok(())
    }

    /// Returns `true` if reading this credential requires a decryption passphrase.
    pub fn encrypted(&self) -> Result<bool, String> {
        match self {
            Source::P12(_) => Ok(true),
            Source::Pem { key, .. } => Ok(key_block(key)?.label == "ENCRYPTED PRIVATE KEY"),
        }
    }

    /// Loads the certificate and decrypts the private key using `passphrase` (ignored for unencrypted PEM keys).
    pub fn read(&self, passphrase: &str) -> Result<User, String> {
        match self {
            Source::Pem { certificate, key } => {
                // The file may hold the key too: its text is wiped.
                let held = text(certificate)?;
                let certificates: Vec<Vec<u8>> = pem::blocks(&held)
                    .into_iter()
                    .filter(|block| block.label == "CERTIFICATE")
                    .map(|mut block| std::mem::take(&mut block.der))
                    .collect();
                crate::wipe(&mut held.into_bytes());
                if certificates.is_empty() {
                    return Err(format!("{} holds no certificate", certificate.display()));
                }
                let block = key_block(key)?;
                let shown = key.display();
                let key = match block.label.as_str() {
                    "ENCRYPTED PRIVATE KEY" => {
                        let (info, _) = expect(&block.der, SEQUENCE).ok_or_else(|| no_key(key))?;
                        let (algorithm, info) =
                            expect(info, SEQUENCE).ok_or_else(|| no_key(key))?;
                        let (data, _) = expect(info, OCTETS).ok_or_else(|| no_key(key))?;
                        decrypt(algorithm, data, passphrase).map_err(|why| match why.as_str() {
                            OLD_CIPHERS => format!(
                                "{shown} is {why}. Convert it once with: openssl pkcs8 -topk8 -v2 \
                                 aes-256-cbc -in {shown} -out {shown}.new && mv {shown}.new \
                                 {shown} && chmod 600 {shown} (with OpenSSL 3, add -legacy)"
                            ),
                            _ => format!("{shown}: {why}"),
                        })?
                    }
                    "PRIVATE KEY" => block.der.clone(),
                    "RSA PRIVATE KEY" => {
                        let algorithm = der::rsa();
                        let mut parts = [wrap(INTEGER, &[0]), algorithm, wrap(OCTETS, &block.der)];
                        let mut inner = parts.concat();
                        parts.iter_mut().for_each(|part| crate::wipe(part));
                        let info = wrap(SEQUENCE, &inner);
                        crate::wipe(&mut inner);
                        info
                    }
                    _ => {
                        return Err(format!(
                            "{shown} holds a {} key; only RSA keys are read",
                            block.label
                        ))
                    }
                };
                pair(certificates, key, true)
                    .map_err(|why| format!("{why} ({})", certificate.display()))
            }
            Source::P12(path) => {
                let bytes = read_bounded(path)?;
                p12(&bytes, passphrase).map_err(|why| {
                    let why = match why {
                        Why::Said(why) if why != OLD_CIPHERS => {
                            return format!("{}: {why}", path.display())
                        }
                        Why::Said(why) => format!("it is {why}"),
                        Why::Shape => "its layout is not one this reads".to_owned(),
                    };
                    let globus = path.parent().unwrap_or(Path::new(".")).display();
                    format!(
                        "{0} could not be read: {why}. Split it into usercert.pem and userkey.pem \
                         with: openssl pkcs12 -in {0} -clcerts -nokeys -out {globus}/usercert.pem \
                         && openssl pkcs12 -in {0} -nocerts -out {globus}/userkey.pem && chmod \
                         600 {globus}/userkey.pem (with OpenSSL 3, add -legacy to both pkcs12 \
                         commands)",
                        path.display()
                    )
                })
            }
        }
    }
}

/// Internal error classification for PKCS #12 parsing (specific diagnostic vs. unsupported structure).
enum Why {
    Said(String),
    Shape,
}

impl From<String> for Why {
    fn from(said: String) -> Self {
        Why::Said(said)
    }
}

/// Reads the first `*PRIVATE KEY` PEM block from `key`, zeroizing the raw file contents and
/// rejecting legacy RFC 1421 (`Proc-Type`) header-encrypted keys.
fn key_block(key: &Path) -> Result<pem::Block, String> {
    let held = text(key)?;
    let found = pem::blocks(&held)
        .into_iter()
        .find(|b| b.label.ends_with("PRIVATE KEY"));
    crate::wipe(&mut held.into_bytes());
    let block = found.ok_or_else(|| no_key(key))?;
    if !block.headers.is_empty() {
        let shown = key.display();
        return Err(format!(
            "{shown} is encrypted the old OpenSSL way, which is not read here. Convert it once \
             with: openssl pkcs8 -topk8 -v2 aes-256-cbc -in {shown} -out {shown}.new && mv \
             {shown}.new {shown} && chmod 600 {shown}"
        ));
    }
    Ok(block)
}

/// Reads a bounded file (at most `crate::LIMIT` bytes) into a zeroizing byte buffer.
fn read_bounded(path: &Path) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
    use std::io::Read;
    let file = std::fs::File::open(path)
        .map_err(|error| format!("{} cannot be read: {error}", path.display()))?;
    if !file.metadata().is_ok_and(|meta| meta.is_file()) {
        return Err(format!("{} is not an ordinary file", path.display()));
    }
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    let read = file
        .take(crate::LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("{} cannot be read: {error}", path.display()))?;
    if read as u64 > crate::LIMIT {
        return Err(format!("{} is too large to be a credential file", path.display()));
    }
    Ok(bytes)
}

/// Reads a bounded UTF-8 text file into memory.
fn text(path: &Path) -> Result<String, String> {
    let mut raw = read_bounded(path)?;
    let bytes = std::mem::take(&mut *raw);
    String::from_utf8(bytes).map_err(|err| {
        crate::wipe(&mut err.into_bytes());
        format!("{} is not valid UTF-8 text", path.display())
    })
}

fn no_key(path: &Path) -> String {
    format!("{} holds no private key that can be read", path.display())
}

fn unusable_key() -> String {
    "the private key is not an RSA key of 2048 bits or more".into()
}

fn wrong() -> String {
    "the passphrase is wrong".into()
}

/// Pairs an RSA PKCS #8 private key with its matching certificate by public key equality.
/// If `chain` is `true`, certificates following the matched certificate are preserved as `above`.
fn pair(mut certificates: Vec<Vec<u8>>, mut key: Vec<u8>, chain: bool) -> Result<User, String> {
    let public = RsaKeyPair::from_pkcs8(&key).map(|signer| signer.public().as_ref().to_vec());
    let Ok(public) = public else {
        crate::wipe(&mut key);
        return Err(unusable_key());
    };
    let mine = certificates
        .iter()
        .position(|held| der::parts(held).is_some_and(|parts| parts.public == public.as_slice()));
    let Some(mine) = mine else {
        crate::wipe(&mut key);
        return Err("the private key does not belong to the certificate".into());
    };
    let mut above = certificates.split_off(mine);
    let certificate = above.remove(0);
    if !chain {
        above.clear();
    }
    Ok(User {
        certificate,
        above,
        key,
    })
}

/// Parses a positive DER `INTEGER` representing a key-derivation iteration count in `1..=MOST_ROUNDS`.
fn number(contents: &[u8]) -> Option<u32> {
    if contents.first()? & 0x80 != 0 {
        return None;
    }
    let digits = &contents[contents
        .iter()
        .position(|&d| d != 0)
        .unwrap_or(contents.len())..];
    (digits.len() <= 4)
        .then(|| digits.iter().fold(0_u32, |n, d| n << 8 | *d as u32))
        .filter(|n| (1..=MOST_ROUNDS).contains(n))
}

/// Supported symmetric block ciphers for private key and PKCS #12 content decryption.
#[derive(Clone, Copy)]
enum Cipher {
    TripleDes,
    Aes(usize),
}

impl Cipher {
    fn key_length(self) -> usize {
        match self {
            Cipher::TripleDes => 24,
            Cipher::Aes(bytes) => bytes,
        }
    }

    /// Decrypts `data` in CBC mode and strips PKCS #7 padding; returns `None` on invalid length or padding.
    fn decrypt(self, key: &[u8], iv: &[u8], data: &[u8]) -> Option<Vec<u8>> {
        use cbc::cipher::{block_padding::Pkcs7, BlockDecryptMut, KeyIvInit};
        let mut buffer = data.to_vec();
        let kept = match self {
            Cipher::TripleDes => cbc::Decryptor::<des::TdesEde3>::new_from_slices(key, iv)
                .ok()?
                .decrypt_padded_mut::<Pkcs7>(&mut buffer)
                .map(|kept| kept.len()),
            Cipher::Aes(16) => cbc::Decryptor::<aes::Aes128>::new_from_slices(key, iv)
                .ok()?
                .decrypt_padded_mut::<Pkcs7>(&mut buffer)
                .map(|kept| kept.len()),
            Cipher::Aes(24) => cbc::Decryptor::<aes::Aes192>::new_from_slices(key, iv)
                .ok()?
                .decrypt_padded_mut::<Pkcs7>(&mut buffer)
                .map(|kept| kept.len()),
            Cipher::Aes(_) => cbc::Decryptor::<aes::Aes256>::new_from_slices(key, iv)
                .ok()?
                .decrypt_padded_mut::<Pkcs7>(&mut buffer)
                .map(|kept| kept.len()),
        };
        match kept {
            Ok(kept) => {
                buffer.truncate(kept);
                Some(buffer)
            }
            Err(_) => {
                crate::wipe(&mut buffer);
                None
            }
        }
    }
}

/// Decrypts an ASN.1-wrapped ciphertext using PBES2 (PBKDF2 + AES/3DES-CBC) or PKCS #12 PBE
/// (SHA-1 + 2-key/3-key 3DES-CBC), verifying that the plaintext is a single DER `SEQUENCE`.
fn decrypt(algorithm: &[u8], data: &[u8], passphrase: &str) -> Result<Vec<u8>, String> {
    let unknown = || "it is encrypted in a way this cannot read".to_owned();
    let (oid, parameters) = expect(algorithm, OBJECT).ok_or_else(unknown)?;
    let plain = if oid == PBES2 {
        pbes2(parameters, data, passphrase).ok_or_else(unknown)?
    } else if let Some(&[id @ (3 | 4)]) = oid.strip_prefix(PKCS12_PBE) {
        let (parameters, _) = expect(parameters, SEQUENCE).ok_or_else(unknown)?;
        let (salt, parameters) = expect(parameters, OCTETS).ok_or_else(unknown)?;
        let (rounds, _) = expect(parameters, INTEGER).ok_or_else(unknown)?;
        let rounds = number(rounds).ok_or_else(unknown)?;
        // Three-key triple DES (3), or two-key (4), whose third key is its first.
        let mut key = derive12(passphrase, salt, rounds, 1, if id == 3 { 24 } else { 16 });
        if id == 4 {
            key.extend_from_within(..8);
        }
        let iv = derive12(passphrase, salt, rounds, 2, 8);
        let plain = Cipher::TripleDes.decrypt(&key, &iv, data);
        crate::wipe(&mut key);
        plain
    } else if oid.starts_with(PKCS12_PBE) {
        return Err(OLD_CIPHERS.into());
    } else {
        return Err(unknown());
    };
    let mut plain = plain.ok_or_else(wrong)?;
    match der::item(&plain) {
        Some((SEQUENCE, _, [])) => Ok(plain),
        _ => {
            crate::wipe(&mut plain);
            Err(wrong())
        }
    }
}

/// Evaluates PBES2 decryption (RFC 8018 Section 6.2).
///
/// Returns `None` if the algorithm parameters are unsupported, `Some(None)` if CBC unpadding fails,
/// or `Some(Some(plaintext))` on success.
fn pbes2(parameters: &[u8], data: &[u8], passphrase: &str) -> Option<Option<Vec<u8>>> {
    let (parameters, _) = expect(parameters, SEQUENCE)?;
    let (derivation, scheme) = expect(parameters, SEQUENCE)?;
    let (oid, derivation) = expect(derivation, OBJECT)?;
    if oid != PBKDF2 {
        return None;
    }
    let (derivation, _) = expect(derivation, SEQUENCE)?;
    let (salt, derivation) = expect(derivation, OCTETS)?;
    let (rounds, mut derivation) = expect(derivation, INTEGER)?;
    if let Some((_, rest)) = expect(derivation, INTEGER) {
        derivation = rest;
    }
    let hmac = match expect(derivation, SEQUENCE) {
        None => ring::pbkdf2::PBKDF2_HMAC_SHA1,
        Some((prf, _)) => match expect(prf, OBJECT)?.0.strip_prefix(HMAC)? {
            [7] => ring::pbkdf2::PBKDF2_HMAC_SHA1,
            [9] => ring::pbkdf2::PBKDF2_HMAC_SHA256,
            [10] => ring::pbkdf2::PBKDF2_HMAC_SHA384,
            [11] => ring::pbkdf2::PBKDF2_HMAC_SHA512,
            _ => return None,
        },
    };
    let (scheme, _) = expect(scheme, SEQUENCE)?;
    let (oid, scheme) = expect(scheme, OBJECT)?;
    let (iv, _) = expect(scheme, OCTETS)?;
    let cipher = match oid.strip_prefix(AES_CBC) {
        Some([0x02]) => Cipher::Aes(16),
        Some([0x16]) => Cipher::Aes(24),
        Some([0x2a]) => Cipher::Aes(32),
        _ if oid == TRIPLE_DES => Cipher::TripleDes,
        _ => return None,
    };
    let rounds = NonZeroU32::new(number(rounds)?)?;
    let mut key = vec![0; cipher.key_length()];
    ring::pbkdf2::derive(hmac, rounds, salt, passphrase.as_bytes(), &mut key);
    let plain = cipher.decrypt(&key, iv, data);
    crate::wipe(&mut key);
    Some(plain)
}

/// Derives `length` bytes of key (`id = 1`) or IV (`id = 2`) material using the PKCS #12 KDF
/// (RFC 7292 Appendix B.2) with SHA-1 and a NUL-terminated UTF-16BE passphrase encoding.
fn derive12(passphrase: &str, salt: &[u8], rounds: u32, id: u8, length: usize) -> Vec<u8> {
    const V: usize = 64;
    let fill = |part: &[u8]| -> Vec<u8> {
        part.iter()
            .cycle()
            .take(V * part.len().div_ceil(V))
            .copied()
            .collect()
    };
    let mut password: Vec<u8> = passphrase
        .encode_utf16()
        .flat_map(u16::to_be_bytes)
        .collect();
    password.extend([0, 0]);
    let mut input = [fill(salt), fill(&password)].concat();
    crate::wipe(&mut password);
    let mut out = Vec::with_capacity(length + 20);
    while out.len() < length {
        let mut context = ring::digest::Context::new(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY);
        context.update(&[id; V]);
        context.update(&input);
        let mut hashed = context.finish();
        for _ in 1..rounds {
            hashed = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, hashed.as_ref());
        }
        out.extend_from_slice(hashed.as_ref());
        let mut step: Vec<u8> = hashed.as_ref().iter().cycle().take(V).copied().collect();
        for block in input.chunks_mut(V) {
            let mut carry = 1_u16;
            for (byte, add) in block.iter_mut().zip(&step).rev() {
                let sum = *byte as u16 + *add as u16 + carry;
                *byte = sum as u8;
                carry = sum >> 8;
            }
        }
        crate::wipe(&mut step);
    }
    crate::wipe(&mut input);
    if out.len() > length {
        crate::wipe(&mut out[length..]);
    }
    out.truncate(length);
    out
}

/// Parses one expected DER element, mapping structural mismatch to [`Why::Shape`].
fn take(bytes: &[u8], tag: u8) -> Result<(&[u8], &[u8]), Why> {
    expect(bytes, tag).ok_or(Why::Shape)
}

/// Extracts `EncryptedContentInfo.encryptedContent`, handling both primitive `[0]` (`0x80`) and
/// BER-normalized constructed `[0]` (`0xa0`) holding chunked `OCTET STRING`s.
fn encrypted_content(bytes: &[u8]) -> Result<Vec<u8>, Why> {
    let (tag, contents, _) = der::item(bytes).ok_or(Why::Shape)?;
    match tag {
        0x80 => Ok(contents.to_vec()),
        0xa0 => {
            let mut flat = Vec::new();
            let mut cursor = contents;
            while !cursor.is_empty() {
                let (chunk, next) = take(cursor, OCTETS)?;
                flat.extend_from_slice(chunk);
                cursor = next;
            }
            Ok(flat)
        }
        _ => Err(Why::Shape),
    }
}

/// Parses a DER or BER (including indefinite-length) PKCS #12 `PFX` archive (RFC 7292 Section 4),
/// extracting its X.509 certificates and single private key.
fn p12(bytes: &[u8], passphrase: &str) -> Result<User, Why> {
    let normalized = zeroize::Zeroizing::new(der::ber_to_der(bytes).ok_or(Why::Shape)?);
    let (pfx, _) = take(&normalized, SEQUENCE)?;
    let (_, pfx) = take(pfx, INTEGER)?;
    let (content, _) = take(pfx, SEQUENCE)?;
    let (oid, content) = take(content, OBJECT)?;
    if oid != DATA {
        return Err(Why::Shape);
    }
    let (content, _) = take(content, 0xa0)?;
    let (content, _) = take(content, OCTETS)?;
    let (mut safes, _) = take(content, SEQUENCE)?;
    let (mut certificates, mut keys) = (Vec::new(), Keys(Vec::new()));
    while !safes.is_empty() {
        let (info, rest) = take(safes, SEQUENCE)?;
        safes = rest;
        let (oid, info) = take(info, OBJECT)?;
        let (wrapped, _) = take(info, 0xa0)?;
        let mut contents = if oid == DATA {
            take(wrapped, OCTETS)?.0.to_vec()
        } else if oid == ENCRYPTED_DATA {
            let (data, _) = take(wrapped, SEQUENCE)?;
            let (_, data) = take(data, INTEGER)?;
            let (data, _) = take(data, SEQUENCE)?;
            let (_, data) = take(data, OBJECT)?;
            let (algorithm, data) = take(data, SEQUENCE)?;
            let encrypted = encrypted_content(data)?;
            decrypt(algorithm, &encrypted, passphrase)?
        } else {
            continue;
        };
        let read = bags(&contents, passphrase, &mut certificates, &mut keys.0);
        crate::wipe(&mut contents);
        read?;
    }
    if keys.0.len() != 1 {
        let said = format!("it holds {} private keys; one is needed", keys.0.len());
        return Err(Why::Said(said));
    }
    Ok(pair(certificates, std::mem::take(&mut keys.0[0]), false)?)
}

/// RAII container ensuring extracted PKCS #12 private keys are zeroized on early exit.
struct Keys(Vec<Vec<u8>>);

impl Drop for Keys {
    fn drop(&mut self) {
        self.0.iter_mut().for_each(|key| crate::wipe(key));
    }
}

/// Extracts `keyBag`, `pkcs8ShroudedKeyBag`, and X.509 `certBag` entries from a `SafeContents` sequence.
fn bags(
    contents: &[u8],
    passphrase: &str,
    certificates: &mut Vec<Vec<u8>>,
    keys: &mut Vec<Vec<u8>>,
) -> Result<(), Why> {
    let (mut list, _) = take(contents, SEQUENCE)?;
    while !list.is_empty() {
        let (bag, rest) = take(list, SEQUENCE)?;
        list = rest;
        let (oid, bag) = take(bag, OBJECT)?;
        let (value, _) = take(bag, 0xa0)?;
        match oid.strip_prefix(BAG) {
            Some([1]) => keys.push(value.to_vec()),
            Some([2]) => {
                let (info, _) = take(value, SEQUENCE)?;
                let (algorithm, info) = take(info, SEQUENCE)?;
                let (data, _) = take(info, OCTETS)?;
                keys.push(decrypt(algorithm, data, passphrase)?);
            }
            Some([3]) => {
                let (bag, _) = take(value, SEQUENCE)?;
                let (kind, bag) = take(bag, OBJECT)?;
                if kind == X509 {
                    let (inner, _) = take(bag, 0xa0)?;
                    certificates.push(take(inner, OCTETS)?.0.to_vec());
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Prompts for and reads a single UTF-8 passphrase line from standard input, returning a
/// zeroizing [`Passphrase`].
///
/// On Unix systems when standard input is a TTY, `prompt` is written to standard error and
/// terminal echo is disabled (`~ECHO | ECHONL`) for the duration of the read. When standard input
/// is not a TTY, one line is read silently without printing the prompt. On non-Unix targets,
/// terminal echo is not suppressed.
pub fn passphrase(prompt: &str) -> std::io::Result<Passphrase> {
    use std::io::BufRead;
    let quiet = Quiet::new(prompt)?;
    // Pre-allocate so typical passphrases are never reallocated before zeroization; stdin's own
    // internal BufRead buffer is outside this crate's control.
    let mut bytes = zeroize::Zeroizing::new(Vec::with_capacity(4096));
    let read = std::io::stdin().lock().read_until(b'\n', &mut bytes);
    drop(quiet);
    let line = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let kept = std::str::from_utf8(line).map(|s| Passphrase::new(s.to_owned()));
    drop(bytes);
    read?;
    kept.map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "the passphrase is not UTF-8 text",
        )
    })
}

/// Serializes terminal-mode and signal-handler manipulation across concurrent callers.
#[cfg(unix)]
static PROMPT_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Saved terminal attributes and complete `sigaction` dispositions for an active prompt.
#[cfg(unix)]
struct SavedPrompt {
    termios: libc::termios,
    actions: [libc::sigaction; 4],
}

/// RAII guard that disables terminal echo on Unix and restores prior `termios` and full
/// `sigaction` dispositions on drop or upon receiving a terminating signal.
#[cfg(unix)]
struct Quiet {
    _lock: std::sync::MutexGuard<'static, ()>,
    saved: Option<&'static SavedPrompt>,
}

/// Signals intercepted during masked passphrase entry to restore terminal echo before exit.
#[cfg(unix)]
const ENDING: [libc::c_int; 4] = [libc::SIGINT, libc::SIGQUIT, libc::SIGHUP, libc::SIGTERM];

/// Pointer to the immutable [`SavedPrompt`] for the currently active prompt; published with
/// `Ordering::Release` and read in [`interrupted`] with `Ordering::Acquire`. Intentionally leaked
/// so an in-flight signal handler on any thread never dereferences freed memory.
#[cfg(unix)]
static ACTIVE: std::sync::atomic::AtomicPtr<SavedPrompt> =
    std::sync::atomic::AtomicPtr::new(std::ptr::null_mut());

/// Async-signal-safe handler that restores terminal echo, reinstates the complete previous
/// `sigaction` disposition (preserving `SA_SIGINFO`, `sa_flags`, and `sa_mask`), and re-raises `signal`.
#[cfg(unix)]
extern "C" fn interrupted(signal: libc::c_int) {
    use std::sync::atomic::Ordering::Acquire;
    let at = ENDING.iter().position(|ending| *ending == signal);
    // SAFETY: tcsetattr, sigaction, and raise are POSIX async-signal-safe. When non-null, `saved`
    // was published with Release ordering as an immutable &'static SavedPrompt that is never freed.
    unsafe {
        let saved = ACTIVE.load(Acquire);
        if let Some(saved) = saved.as_ref() {
            libc::tcsetattr(0, libc::TCSANOW, &saved.termios);
            if let Some(idx) = at {
                libc::sigaction(signal, &saved.actions[idx], std::ptr::null_mut());
            } else {
                let mut dfl: libc::sigaction = std::mem::zeroed();
                dfl.sa_sigaction = libc::SIG_DFL;
                libc::sigemptyset(&mut dfl.sa_mask);
                libc::sigaction(signal, &dfl, std::ptr::null_mut());
            }
        } else {
            let mut dfl: libc::sigaction = std::mem::zeroed();
            dfl.sa_sigaction = libc::SIG_DFL;
            libc::sigemptyset(&mut dfl.sa_mask);
            libc::sigaction(signal, &dfl, std::ptr::null_mut());
        }
        libc::raise(signal);
    }
}

#[cfg(unix)]
impl Quiet {
    fn new(prompt: &str) -> std::io::Result<Self> {
        use std::io::Write;
        use std::sync::atomic::Ordering::Release;
        let lock = PROMPT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: isatty only inspects the file descriptor number.
        if unsafe { libc::isatty(0) } != 1 {
            return Ok(Quiet {
                _lock: lock,
                saved: None,
            });
        }
        eprint!("{prompt}");
        std::io::stderr().flush()?;
        // SAFETY: zeroed termios is valid storage for tcgetattr to populate.
        let mut saved_termios: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: descriptor 0 is a terminal and saved_termios is valid writable storage.
        if unsafe { libc::tcgetattr(0, &mut saved_termios) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut quiet = saved_termios;
        quiet.c_lflag &= !libc::ECHO;
        quiet.c_lflag |= libc::ECHONL;
        let mut actions: [libc::sigaction; 4] = [unsafe { std::mem::zeroed() }; 4];
        for (slot, &signal) in actions.iter_mut().zip(&ENDING) {
            // SAFETY: querying current sigaction with a null new-action pointer has no side effects.
            if unsafe { libc::sigaction(signal, std::ptr::null(), slot) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        let kept: &'static SavedPrompt = Box::leak(Box::new(SavedPrompt {
            termios: saved_termios,
            actions,
        }));
        ACTIVE.store(std::ptr::from_ref(kept).cast_mut(), Release);
        // SAFETY: zeroed sigaction initialized with valid handler, empty mask, and zero flags.
        let mut new_action: libc::sigaction = unsafe { std::mem::zeroed() };
        new_action.sa_sigaction = interrupted as extern "C" fn(libc::c_int) as libc::sighandler_t;
        new_action.sa_flags = 0;
        unsafe { libc::sigemptyset(&mut new_action.sa_mask) };
        for (prev, &signal) in kept.actions.iter().zip(&ENDING) {
            let ignored = (prev.sa_flags & libc::SA_SIGINFO) == 0 && prev.sa_sigaction == libc::SIG_IGN;
            if !ignored {
                // SAFETY: `interrupted` calls only POSIX async-signal-safe functions and reads
                // `ACTIVE` with Acquire ordering.
                unsafe { libc::sigaction(signal, &new_action, std::ptr::null_mut()) };
            }
        }
        // SAFETY: quiet is a modified copy of the terminal's current termios.
        if unsafe { libc::tcsetattr(0, libc::TCSANOW, &quiet) } != 0 {
            let error = std::io::Error::last_os_error();
            drop(Quiet {
                _lock: lock,
                saved: Some(kept),
            });
            return Err(error);
        }
        Ok(Quiet {
            _lock: lock,
            saved: Some(kept),
        })
    }
}

#[cfg(unix)]
impl Drop for Quiet {
    fn drop(&mut self) {
        if let Some(saved) = self.saved {
            // SAFETY: restores original termios and full sigaction dispositions before clearing ACTIVE.
            unsafe {
                libc::tcsetattr(0, libc::TCSANOW, &saved.termios);
                for (signal, action) in ENDING.iter().zip(&saved.actions) {
                    libc::sigaction(*signal, action, std::ptr::null_mut());
                }
            }
            ACTIVE.store(std::ptr::null_mut(), std::sync::atomic::Ordering::Release);
        }
    }
}

/// Fallback prompt guard on non-Unix targets; terminal echo is not suppressed.
#[cfg(not(unix))]
struct Quiet;

#[cfg(not(unix))]
impl Quiet {
    fn new(prompt: &str) -> std::io::Result<Self> {
        use std::io::Write;
        eprint!("{prompt}");
        std::io::stderr().flush()?;
        Ok(Quiet)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pkcs12_derivation_matches_a_published_vector() {
        // RFC 7292 gives none; this is the widely used vector of the Bouncy Castle and OpenSSL
        // test suites: password "smeg", salt 0A58CF64530D823F, 1 round, SHA-1.
        let salt = [0x0a, 0x58, 0xcf, 0x64, 0x53, 0x0d, 0x82, 0x3f];
        let key = derive12("smeg", &salt, 1, 1, 24);
        let iv = derive12("smeg", &salt, 1, 2, 8);
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02X}")).collect::<String>();
        assert_eq!(
            hex(&key),
            "8AAAE6297B6CB04642AB5B077851284EB7128F1A2A7FBCA3"
        );
        assert_eq!(hex(&iv), "79993DFE048D3B76");
    }

    #[test]
    fn whole_numbers_are_read_within_their_limits() {
        assert_eq!(number(&[0x08, 0x00]), Some(2048));
        assert_eq!(number(&[0x00, 0x80]), Some(128));
        assert_eq!(number(&[0]), None);
        assert_eq!(number(&[0xff]), None, "negative");
        assert_eq!(number(&[0x7f, 0xff, 0xff, 0xff]), None, "too many rounds");
    }

    #[test]
    fn passphrase_redacts_debug_output() {
        let secret = Passphrase::from("top-secret-passphrase");
        assert_eq!(&*secret, "top-secret-passphrase");
        assert_eq!(format!("{secret:?}"), "Passphrase([REDACTED])");
        assert!(!format!("{secret:?}").contains("top-secret"));
    }
}
