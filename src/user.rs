//! Read the user's own certificate and private key, the pair a certificate authority issued:
//! `usercert.pem` and `userkey.pem`, or a `.p12` file, decrypting the key with its passphrase.
//!
//! Written from RFC 8018 (PBES2, PBKDF2), RFC 7292 (PKCS #12, its key derivation in appendix B
//! and its encryption in appendix C), RFC 5958 (PKCS #8) and RFC 8017 (RSA keys); no PKCS
//! library was read or copied. Limits: RSA keys only. Keys encrypted the old OpenSSL way (a
//! `Proc-Type` header) and `.p12` files that encrypt with RC2 are refused, with the `openssl`
//! command that converts them. Key bytes and the passphrase are wiped where this code holds
//! them; the copy handed to the TLS library and the standard input's buffer are not.

use crate::der::{expect, wrap, INTEGER, OBJECT, OCTETS, SEQUENCE};
use crate::{der, pem, Loaded};
use ring::signature::RsaKeyPair;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};

/// The algorithm identifiers read here, as the contents of their OBJECT IDENTIFIER.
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
/// What a `.p12` encrypted with RC2 or RC4 is, which this does not read.
const OLD_CIPHERS: &str = "encrypted with RC2 or RC4, which this does not read";
/// The most rounds of key derivation done for a passphrase.
const MOST_ROUNDS: u32 = 10_000_000;

/// The user's certificate and the private key that belongs to it.
pub struct User {
    /// The certificate, DER.
    pub certificate: Vec<u8>,
    /// The certificates that followed it in its file, in order: those above it, when the file
    /// holds a chain (a proxy, or a certificate with its authorities).
    pub above: Vec<Vec<u8>>,
    /// The private key, PKCS #8 DER; never shown.
    key: Vec<u8>,
}

impl Drop for User {
    fn drop(&mut self) {
        crate::wipe(&mut self.key);
    }
}

impl User {
    /// The pair as a TLS client presents it.
    pub fn loaded(&self) -> Loaded {
        Loaded {
            chain: std::iter::once(&self.certificate)
                .chain(&self.above)
                .map(|held| CertificateDer::from(held.clone()))
                .collect(),
            key: PrivateKeyDer::Pkcs8(self.key.clone().into()),
        }
    }

    /// The key, ready to sign.
    pub(crate) fn signer(&self) -> Result<RsaKeyPair, String> {
        RsaKeyPair::from_pkcs8(&self.key).map_err(|_| unusable_key())
    }
}

/// Where the user's certificate and key are.
#[derive(Clone, Debug, PartialEq)]
pub enum Source {
    /// A certificate file and a key file, both PEM.
    Pem { certificate: PathBuf, key: PathBuf },
    /// One PKCS #12 file holding both.
    P12(PathBuf),
}

impl Source {
    /// Find them the way grid tools look: the files `X509_USER_CERT` and `X509_USER_KEY` name,
    /// else `usercert.pem` and `userkey.pem` in the folder `globus` (`~/.globus`), else
    /// `usercred.p12` there, else the only `.p12` file there.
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
                 nor a .p12 file. Get a certificate from your certificate authority (for CMS, the \
                 CERN CA at https://ca.cern.ch), save it in {shown}, and run chmod 600 on it."
            )),
            _ => Err(format!(
                "{shown} holds several .p12 files ({}); rename the one to use usercred.p12.",
                bundles.iter().filter_map(|p| p.file_name()?.to_str()).collect::<Vec<_>>().join(", ")
            )),
        }
    }

    /// The file holding the private key.
    pub fn key(&self) -> &Path {
        match self {
            Source::Pem { key, .. } => key,
            Source::P12(path) => path,
        }
    }

    /// Refuse a key file that other accounts on this machine can read, saying how to fix it.
    pub fn private(&self) -> Result<(), String> {
        let path = self.key();
        let held = std::fs::metadata(path)
            .map_err(|error| format!("{} cannot be read: {error}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if held.permissions().mode() & 0o077 != 0 {
                return Err(format!(
                    "{0} holds your private key, and other accounts on this machine can read it. \
                     Make it yours alone with: chmod 600 {0}",
                    path.display()
                ));
            }
        }
        let _ = held;
        Ok(())
    }

    /// Whether the key is encrypted, so that a passphrase must be asked for.
    pub fn encrypted(&self) -> Result<bool, String> {
        match self {
            Source::P12(_) => Ok(true),
            Source::Pem { key, .. } => Ok(key_block(key)?.label == "ENCRYPTED PRIVATE KEY"),
        }
    }

    /// Read the certificate and decrypt the key with the passphrase (unused when it is not
    /// encrypted).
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
                let bytes = std::fs::read(path)
                    .map_err(|error| format!("{} cannot be read: {error}", path.display()))?;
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

/// Why a `.p12` file was not read: something to say, or a layout not understood.
enum Why {
    Said(String),
    Shape,
}

impl From<String> for Why {
    fn from(said: String) -> Self {
        Why::Said(said)
    }
}

/// The private key block of a PEM key file, the file's text wiped from memory; a key encrypted
/// the old OpenSSL way (a `Proc-Type` header) is refused with the command that converts it.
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

/// The text of a small file.
fn text(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path)
        .map_err(|error| format!("{} cannot be read: {error}", path.display()))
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

/// The certificate the key belongs to, with the key and, when `chain` is true, the
/// certificates after it; the key must be RSA.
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

/// A whole number of a few bytes, as an iteration count is written.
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

/// The block ciphers keys are encrypted with.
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

    /// Decrypt in CBC mode and remove the padding; None when the padding is wrong.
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

/// Decrypt data under an algorithm identifier (its contents: the OID, then its parameters):
/// PBES2 with PBKDF2 and 3DES or AES, or the PKCS #12 scheme with SHA-1 and 3DES. The result
/// must be one DER value, or the passphrase was wrong.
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

/// PBES2 (RFC 8018 section 6.2): PBKDF2 with an HMAC, then a CBC cipher; None for parameters
/// not understood, Some(None) when the padding shows the passphrase was wrong.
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

/// The key derivation of PKCS #12 (RFC 7292 appendix B.2) with SHA-1: `id` 1 makes a key and 2
/// an initial vector, `length` bytes of it, from the passphrase as UTF-16 ending in a zero.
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
        let step: Vec<u8> = hashed.as_ref().iter().cycle().take(V).copied().collect();
        for block in input.chunks_mut(V) {
            let mut carry = 1_u16;
            for (byte, add) in block.iter_mut().zip(&step).rev() {
                let sum = *byte as u16 + *add as u16 + carry;
                *byte = sum as u8;
                carry = sum >> 8;
            }
        }
    }
    crate::wipe(&mut input);
    out.truncate(length);
    out
}

/// Take the next value when it has the tag wanted, or say the layout was not understood.
fn take(bytes: &[u8], tag: u8) -> Result<(&[u8], &[u8]), Why> {
    expect(bytes, tag).ok_or(Why::Shape)
}

/// Read a PKCS #12 file (RFC 7292 section 4): its certificates and its one private key.
fn p12(bytes: &[u8], passphrase: &str) -> Result<User, Why> {
    let (pfx, _) = take(bytes, SEQUENCE)?;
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
            let (encrypted, _) = take(data, 0x80)?;
            decrypt(algorithm, encrypted, passphrase)?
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

/// Keys read so far, wiped however the reading ends.
struct Keys(Vec<Vec<u8>>);

impl Drop for Keys {
    fn drop(&mut self) {
        self.0.iter_mut().for_each(|key| crate::wipe(key));
    }
}

/// Read a list of bags: certificates, and keys plain or encrypted.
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

/// Ask for a passphrase on the terminal without showing it; read one line of standard input
/// when that is not a terminal.
pub fn passphrase(prompt: &str) -> std::io::Result<String> {
    use std::io::BufRead;
    let quiet = Quiet::new(prompt)?;
    // Room enough that the line is never moved, so the one copy here is the one wiped; the
    // standard input's own buffer is not reached.
    let mut bytes = Vec::with_capacity(4096);
    let read = std::io::stdin().lock().read_until(b'\n', &mut bytes);
    drop(quiet);
    let line = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let kept = std::str::from_utf8(line).map(str::to_owned);
    crate::wipe(&mut bytes);
    read?;
    kept.map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "the passphrase is not UTF-8 text",
        )
    })
}

/// The terminal's settings while a passphrase is typed: what is typed is not shown, and the
/// settings come back when this is dropped, or when a signal ends the program first.
#[cfg(unix)]
struct Quiet(Option<(libc::termios, [libc::sighandler_t; 4])>);

/// The signals that end a program at a prompt: Ctrl-C, Ctrl-\\, a hang-up, and kill.
#[cfg(unix)]
const ENDING: [libc::c_int; 4] = [libc::SIGINT, libc::SIGQUIT, libc::SIGHUP, libc::SIGTERM];

/// The terminal's own settings for the signal handler to put back, those of the prompt now
/// showing; each prompt's are kept for good (a few bytes), so the handler never reads freed memory.
#[cfg(unix)]
static SAVED: std::sync::atomic::AtomicPtr<libc::termios> =
    std::sync::atomic::AtomicPtr::new(std::ptr::null_mut());

/// The handler each signal of `ENDING` had before the prompt, to hand the signal on to.
#[cfg(unix)]
static BEFORE: [std::sync::atomic::AtomicUsize; 4] =
    [const { std::sync::atomic::AtomicUsize::new(0) }; 4];

/// On a signal while the passphrase is typed: show what is typed again, then hand the signal to
/// the handler there was before (by default, ending the program as it would have). A handler of
/// the program's own that returns leaves the rest of the passphrase shown as it is typed.
#[cfg(unix)]
extern "C" fn interrupted(signal: libc::c_int) {
    use std::sync::atomic::Ordering::Relaxed;
    let at = ENDING.iter().position(|ending| *ending == signal);
    let before = at.map_or(libc::SIG_DFL, |at| BEFORE[at].load(Relaxed));
    // SAFETY: tcsetattr, signal and raise are async-signal-safe, and a saved pointer is to a
    // termios tcgetattr filled in that is never freed.
    unsafe {
        let saved = SAVED.load(Relaxed);
        if !saved.is_null() {
            libc::tcsetattr(0, libc::TCSANOW, saved);
        }
        libc::signal(signal, before);
        libc::raise(signal);
    }
}

#[cfg(unix)]
impl Quiet {
    fn new(prompt: &str) -> std::io::Result<Self> {
        use std::io::Write;
        // SAFETY: isatty only examines the descriptor number it is given.
        if unsafe { libc::isatty(0) } != 1 {
            return Ok(Quiet(None));
        }
        eprint!("{prompt}");
        std::io::stderr().flush()?;
        // SAFETY: a zeroed termios is a valid value for tcgetattr to fill in.
        let mut saved: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: descriptor 0 is a terminal and saved is our own termios.
        if unsafe { libc::tcgetattr(0, &mut saved) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut quiet = saved;
        quiet.c_lflag &= !libc::ECHO;
        quiet.c_lflag |= libc::ECHONL;
        let kept: &'static libc::termios = Box::leak(Box::new(saved));
        SAVED.store(
            std::ptr::from_ref(kept).cast_mut(),
            std::sync::atomic::Ordering::Relaxed,
        );
        let handler = interrupted as extern "C" fn(libc::c_int) as libc::sighandler_t;
        // Each signal's handler is read and kept before the new one is put in its place, and a
        // signal that was ignored stays ignored.
        let previous = ENDING.map(|signal| {
            // SAFETY: a zeroed sigaction is a valid value for sigaction to fill in; asking with a
            // null new action changes nothing.
            let mut before: libc::sigaction = unsafe { std::mem::zeroed() };
            unsafe { libc::sigaction(signal, std::ptr::null(), &mut before) };
            before.sa_sigaction
        });
        for ((slot, before), signal) in BEFORE.iter().zip(previous).zip(ENDING) {
            slot.store(before, std::sync::atomic::Ordering::Relaxed);
            if before != libc::SIG_IGN {
                // SAFETY: the handler calls only async-signal-safe functions.
                unsafe { libc::signal(signal, handler) };
            }
        }
        // SAFETY: quiet is a copy of the terminal's own settings.
        if unsafe { libc::tcsetattr(0, libc::TCSANOW, &quiet) } != 0 {
            let error = std::io::Error::last_os_error();
            drop(Quiet(Some((saved, previous))));
            return Err(error);
        }
        Ok(Quiet(Some((saved, previous))))
    }
}

#[cfg(unix)]
impl Drop for Quiet {
    fn drop(&mut self) {
        if let Some((saved, previous)) = &self.0 {
            // SAFETY: restores the settings tcgetattr read, then the handlers there were before.
            unsafe {
                libc::tcsetattr(0, libc::TCSANOW, saved);
                for (signal, handler) in ENDING.iter().zip(previous) {
                    libc::signal(*signal, *handler);
                }
                SAVED.store(std::ptr::null_mut(), std::sync::atomic::Ordering::Relaxed);
            }
        }
    }
}

/// Nothing is hidden on this platform; the prompt is still shown.
#[cfg(not(unix))]
struct Quiet;

#[cfg(not(unix))]
impl Quiet {
    fn new(prompt: &str) -> std::io::Result<Self> {
        eprint!("{prompt}");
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
}
