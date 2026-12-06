//! Generation and atomic persistence of RFC 3820 X.509 proxy certificates carrying optional VOMS
//! Attribute Certificates.
//!
//! Proxy certificates are constructed according to RFC 3820 Section 3 and OGF GFD-I.182 Section 3.6,
//! matching the file layout emitted by `voms-proxy-init`:
//!
//! - A fresh 2048-bit RSA key pair is generated via `rsa` using OS entropy; signing is performed
//!   by `ring` using the issuer's private key and digest algorithm (`SHA-256`, `SHA-384`, or `SHA-512`).
//! - The proxy subject appends a `CN=<serial>` RDN to the issuer's exact DER-encoded subject DN.
//! - The validity interval begins 300 seconds prior to `now` (to tolerate clock skew) and ends at
//!   the earlier of `now + seconds` or the issuer certificate's `NotAfter`.
//! - Extensions comprise the optional non-critical VOMS extension (`1.3.6.1.4.1.8005.100.100.5`),
//!   followed by critical `KeyUsage` (intersected with the issuer's permitted usages), critical
//!   `BasicConstraints` (`CA:FALSE`), and critical `ProxyCertInfo` (`id-ppl-inheritAll`).
//! - Output PEM ordering is: proxy certificate, PKCS #1 proxy private key, user certificate, and
//!   any remaining issuer chain certificates.

use crate::der::{self, wrap, BOOLEAN, INTEGER, OBJECT, OCTETS, SEQUENCE, SET};
use crate::pem;
use crate::user::User;
use ring::rand::{SecureRandom, SystemRandom};
use rsa::traits::PublicKeyParts;
use std::path::Path;

const SHA_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01];
const COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
const BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
/// Permitted proxy `KeyUsage` mask (digitalSignature, keyEncipherment, dataEncipherment,
/// keyAgreement); defaults to digitalSignature and keyEncipherment when omitted on the issuer.
const USES: u8 = 0b1011_1000;
const USUAL_USES: u8 = 0b1010_0000;
/// DER-encoded `ProxyCertInfoExtension` with policy language `id-ppl-inheritAll` and unconstrained path length.
const INHERIT_ALL: &[u8] = &[
    0x30, 0x0c, 0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x15, 0x01,
];

/// A newly constructed PEM-encoded proxy certificate bundle and its expiration timestamp.
pub struct Made {
    /// Complete PEM bundle containing the proxy certificate, PKCS #1 private key, and issuer chain.
    pub text: String,
    /// Proxy `NotAfter` timestamp in seconds since the UNIX epoch.
    pub not_after: i64,
}

impl std::fmt::Debug for Made {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Made")
            .field("not_after", &self.not_after)
            .field("text", &"[REDACTED]")
            .finish()
    }
}

impl Drop for Made {
    /// Zeroizes the PEM buffer on drop because it contains the unencrypted proxy private key.
    fn drop(&mut self) {
        crate::wipe(&mut std::mem::take(&mut self.text).into_bytes());
    }
}

/// Encodes an unsigned big-endian integer as a canonical minimal-length DER `INTEGER`.
fn integer(bytes: &[u8]) -> Vec<u8> {
    let start = bytes
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(bytes.len().saturating_sub(1));
    let digits = &bytes[start..];
    let sign = digits.first().is_none_or(|&b| b & 0x80 != 0);
    wrap(
        INTEGER,
        &[if sign { &[0][..] } else { &[] }, digits].concat(),
    )
}

/// Encodes a UNIX timestamp as DER `UTCTime` (years 1950–2049) or `GeneralizedTime` (outside
/// that range), following RFC 5280 Section 4.1.2.5.
fn moment(seconds: i64) -> Vec<u8> {
    let digits: String = crate::utc(seconds)
        .chars()
        .filter(char::is_ascii_digit)
        .collect();
    let year: i32 = digits.get(0..4).and_then(|y| y.parse().ok()).unwrap_or(0);
    if (1950..=2049).contains(&year) {
        wrap(0x17, format!("{}Z", &digits[2..]).as_bytes())
    } else {
        wrap(der::GENERALIZED_TIME, format!("{digits}Z").as_bytes())
    }
}

/// Encodes an X.509 v3 `Extension` `SEQUENCE` given its OID contents, criticality flag, and raw value.
fn extension(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let flag = if critical {
        wrap(BOOLEAN, &[0xff])
    } else {
        Vec::new()
    };
    wrap(
        SEQUENCE,
        &[wrap(OBJECT, oid), flag, wrap(OCTETS, value)].concat(),
    )
}

/// Generates an RFC 3820 proxy certificate signed by `user`, valid for `seconds` from `now`
/// (clamped to the issuer certificate's `NotAfter`), optionally embedding a DER-encoded VOMS
/// Attribute Certificate.
pub fn proxy(
    user: &User,
    attributes: Option<&[u8]>,
    now: i64,
    seconds: i64,
) -> Result<Made, String> {
    if seconds <= 0 {
        return Err(format!(
            "a proxy must last some time, not {seconds} seconds"
        ));
    }
    if let Some(held) = attributes {
        if !der::whole(held) {
            return Err("the VOMS attribute certificate is not a valid DER SEQUENCE".into());
        }
    }
    let parts = der::parts(&user.certificate).ok_or("your certificate could not be read")?;
    if parts.not_after <= now {
        return Err(format!(
            "your certificate expired at {}; ask your certificate authority for a new one",
            crate::utc(parts.not_after)
        ));
    }
    if parts.not_before > now.saturating_add(300) {
        return Err(format!(
            "your certificate is not valid until {}; check this machine's clock",
            crate::utc(parts.not_before)
        ));
    }
    let signer = user.signer()?;
    let (algorithm, hash) = match parts.algorithm.strip_prefix(SHA_RSA) {
        Some([12]) => (12, &ring::signature::RSA_PKCS1_SHA384),
        Some([13]) => (13, &ring::signature::RSA_PKCS1_SHA512),
        _ => (11, &ring::signature::RSA_PKCS1_SHA256),
    };
    let algorithm = wrap(
        SEQUENCE,
        &[
            wrap(OBJECT, &[SHA_RSA, &[algorithm]].concat()),
            vec![0x05, 0],
        ]
        .concat(),
    );
    let random = SystemRandom::new();
    let mut serial = [0_u8; 4];
    random
        .fill(&mut serial)
        .map_err(|_| "this machine gave no random numbers")?;
    let serial = u32::from_be_bytes(serial) & 0x7fff_ffff | 0x0100_0000;
    let key = rsa::RsaPrivateKey::new(&mut rand_core::OsRng, 2048)
        .map_err(|error| format!("a key could not be made: {error}"))?;
    let public = [
        integer(&key.n().to_bytes_be()),
        integer(&key.e().to_bytes_be()),
    ]
    .concat();
    let public = [vec![0], wrap(SEQUENCE, &public)].concat();
    let public = wrap(SEQUENCE, &[der::rsa(), wrap(0x03, &public)].concat());
    let (_, names, _) = der::item(parts.subject).ok_or("your certificate could not be read")?;
    let number = serial.to_string();
    let common = wrap(
        SEQUENCE,
        &[wrap(OBJECT, COMMON_NAME), wrap(0x13, number.as_bytes())].concat(),
    );
    let subject = wrap(SEQUENCE, &[names, &wrap(SET, &common)].concat());
    let not_after = parts.not_after.min(now.saturating_add(seconds));
    let validity = wrap(SEQUENCE, &[moment(now - 300), moment(not_after)].concat());
    let mut extensions = Vec::new();
    if let Some(held) = attributes {
        let held = wrap(SEQUENCE, &wrap(SEQUENCE, held));
        extensions.extend(extension(der::VOMS, false, &held));
    }
    let uses = parts.uses.map_or(USUAL_USES, |held| held & USES);
    if uses == 0 {
        return Err(
            "your certificate may not be used to sign or to encipher (its key usage), so no \
             proxy can be made from it; ask your certificate authority for a user certificate"
                .into(),
        );
    }
    let unused = uses.trailing_zeros().min(7) as u8;
    let uses = wrap(0x03, &[unused, uses]);
    extensions.extend(extension(der::KEY_USAGE, true, &uses));
    extensions.extend(extension(BASIC_CONSTRAINTS, true, &wrap(SEQUENCE, &[])));
    extensions.extend(extension(der::PROXY[0], true, INHERIT_ALL));
    let fields = [
        wrap(0xa0, &wrap(INTEGER, &[2])),
        integer(&serial.to_be_bytes()),
        algorithm.clone(),
        parts.subject.to_vec(),
        validity,
        subject,
        public,
        wrap(0xa3, &wrap(SEQUENCE, &extensions)),
    ];
    let fields = wrap(SEQUENCE, &fields.concat());
    let mut signature = vec![0; signer.public().modulus_len()];
    signer
        .sign(hash, &random, &fields, &mut signature)
        .map_err(|_| "your key could not sign the proxy")?;
    let signature = wrap(0x03, &[&[0][..], &signature].concat());
    let certificate = wrap(SEQUENCE, &[fields, algorithm, signature].concat());
    let key = rsa::pkcs1::EncodeRsaPrivateKey::to_pkcs1_der(&key)
        .map_err(|error| format!("the new key could not be written: {error}"))?;
    // Pre-allocate the exact PEM length so the buffer holding the proxy private key never reallocates.
    let mut needed = pem::block_len("CERTIFICATE", certificate.len())
        + pem::block_len("RSA PRIVATE KEY", key.as_bytes().len())
        + pem::block_len("CERTIFICATE", user.certificate.len());
    for held in &user.above {
        needed += pem::block_len("CERTIFICATE", held.len());
    }
    let mut text = String::with_capacity(needed);
    pem::write_block(&mut text, "CERTIFICATE", &certificate);
    pem::write_block(&mut text, "RSA PRIVATE KEY", key.as_bytes());
    for held in std::iter::once(&user.certificate).chain(&user.above) {
        pem::write_block(&mut text, "CERTIFICATE", held);
    }
    Ok(Made { text, not_after })
}

/// Atomically writes a PEM proxy bundle to `path` with mode `0600` on Unix.
///
/// Data is written to a randomly named sibling file (`.<filename>.<hex>`) created with
/// `O_CREAT | O_EXCL`, synchronized to disk via `sync_all`, and renamed over `path`. On failure,
/// the temporary sibling file is unlinked; abnormal process termination between creation and
/// rename may leave the temporary `0600` file behind.
pub fn write(path: &Path, text: &str) -> std::io::Result<()> {
    use std::io::Write;
    let mut tag = [0_u8; 6];
    SystemRandom::new()
        .fill(&mut tag)
        .map_err(|_| std::io::Error::other("this machine gave no random numbers"))?;
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("proxy");
    let tag: String = tag.iter().map(|b| format!("{b:02x}")).collect();
    let beside = path.with_file_name(format!(".{name}.{tag}"));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&beside)?;
    let written = file
        .write_all(text.as_bytes())
        .and_then(|_| file.sync_all())
        .and_then(|_| std::fs::rename(&beside, path));
    if written.is_err() {
        let _ = std::fs::remove_file(&beside);
    }
    written
}
