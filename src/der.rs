//! Minimal bounds-checked ASN.1 DER parser and encoder for X.509 certificates, RFC 3820 proxy
//! extensions, and VOMS Attribute Certificates.
//!
//! Parses the subset of certificate fields required for proxy status inspection and proxy
//! construction—subject and issuer Distinguished Names, validity intervals, proxy extensions,
//! `KeyUsage`, and embedded VOMS Attribute Certificates—according to:
//!
//! - RFC 5280 Section 4.1 (X.509 v3 certificate structure): <https://www.rfc-editor.org/rfc/rfc5280#section-4.1>
//! - RFC 3820 Section 3.8 (`ProxyCertInfo` extension): <https://www.rfc-editor.org/rfc/rfc3820#section-3.8>
//! - RFC 5755 Section 4.1 (Attribute Certificate structure): <https://www.rfc-editor.org/rfc/rfc5755#section-4.1>
//! - OGF GFD-I.182 Sections 3.4.1 and 4.1 (VOMS AC extension): <https://www.ogf.org/documents/GFD.182.pdf>
//!
//! A dedicated parser is used because `rustls` rejects RFC 3820 proxy certificates due to their
//! critical `ProxyCertInfo` extension. No trust decisions are performed here, and VOMS Attribute
//! Certificate signatures are not verified; parsed fields are strictly informational.

/// Metadata extracted from a single DER-encoded X.509 certificate.
#[derive(Clone, Debug, PartialEq)]
pub struct Certificate {
    /// Subject Distinguished Name in slash-delimited OpenSSL compatibility format (e.g., `/DC=ch/DC=cern/CN=someone`).
    pub subject: String,
    /// Issuer Distinguished Name in slash-delimited OpenSSL compatibility format.
    pub issuer: String,
    /// Certificate `NotBefore` timestamp in seconds since the UNIX epoch.
    pub not_before: i64,
    /// Certificate `NotAfter` timestamp in seconds since the UNIX epoch.
    pub not_after: i64,
    /// `true` if the certificate carries an RFC 3820 or pre-RFC proxy extension or legacy proxy CN.
    pub proxy: bool,
    /// Parsed VOMS attributes from the first Attribute Certificate in the VOMS extension, if valid.
    pub attributes: Option<Attributes>,
}

/// VOMS group/role attributes and validity interval extracted from an embedded Attribute Certificate.
#[derive(Clone, Debug, PartialEq)]
pub struct Attributes {
    /// Virtual Organisation name derived from the leading FQAN component (e.g., `"cms"`).
    pub organisation: String,
    /// Fully Qualified Attribute Names (FQANs) carried by the Attribute Certificate (e.g., `"/cms/Role=NULL/Capability=NULL"`).
    pub names: Vec<String>,
    /// Attribute Certificate `notBeforeTime` in seconds since the UNIX epoch.
    pub not_before: i64,
    /// Attribute Certificate `notAfterTime` in seconds since the UNIX epoch.
    pub not_after: i64,
}

pub(crate) const SEQUENCE: u8 = 0x30;
pub(crate) const SET: u8 = 0x31;
pub(crate) const OBJECT: u8 = 0x06;
pub(crate) const INTEGER: u8 = 0x02;
pub(crate) const OCTETS: u8 = 0x04;
pub(crate) const BOOLEAN: u8 = 0x01;
pub(crate) const GENERALIZED_TIME: u8 = 0x18;
/// VOMS Attribute Certificate list extension OID (`1.3.6.1.4.1.8005.100.100.5`).
pub(crate) const VOMS: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0xbe, 0x45, 0x64, 0x64, 0x05];
/// VOMS FQAN attribute OID (`1.3.6.1.4.1.8005.100.100.4`).
const NAMES: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0xbe, 0x45, 0x64, 0x64, 0x04];
/// Upper bounds on parsed VO name length, FQAN length, and FQAN count.
const LONGEST_ORGANISATION: usize = 128;
const LONGEST_NAME: usize = 512;
const MOST_NAMES: usize = 256;
/// RFC 3820 `ProxyCertInfo` OID (`1.3.6.1.5.5.7.1.14`) and pre-RFC Globus proxy OID (`1.3.6.1.4.1.3536.1.222`).
pub(crate) const PROXY: [&[u8]; 2] = [
    &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x0e],
    &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x9b, 0x50, 0x01, 0x81, 0x5e],
];

/// Parses one definite-length ASN.1 TLV element, returning `(tag, value, remaining_bytes)`.
pub(crate) fn item(bytes: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = bytes.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (length, rest) = if first < 0x80 {
        (first as usize, rest)
    } else {
        let count = (first & 0x7f) as usize;
        if count == 0 || count > 4 || rest.len() < count {
            return None;
        }
        let (digits, rest) = rest.split_at(count);
        let length = digits
            .iter()
            .fold(0_usize, |sum, digit| sum << 8 | *digit as usize);
        (length, rest)
    };
    if rest.len() < length {
        return None;
    }
    let (contents, rest) = rest.split_at(length);
    Some((tag, contents, rest))
}

/// Parses one ASN.1 TLV element, succeeding only if its tag equals `tag`.
pub(crate) fn expect(bytes: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (found, contents, rest) = item(bytes)?;
    (found == tag).then_some((contents, rest))
}

/// Maps a DER-encoded attribute type OID to its short X.500 name or dotted-decimal string.
fn attribute(oid: &[u8]) -> String {
    let known = match oid {
        [0x55, 0x04, 0x03] => "CN",
        [0x55, 0x04, 0x06] => "C",
        [0x55, 0x04, 0x07] => "L",
        [0x55, 0x04, 0x08] => "ST",
        [0x55, 0x04, 0x0a] => "O",
        [0x55, 0x04, 0x0b] => "OU",
        [0x55, 0x04, 0x05] => "serialNumber",
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x01] => "emailAddress",
        [0x09, 0x92, 0x26, 0x89, 0x93, 0xf2, 0x2c, 0x64, 0x01, 0x01] => "UID",
        [0x09, 0x92, 0x26, 0x89, 0x93, 0xf2, 0x2c, 0x64, 0x01, 0x19] => "DC",
        _ => "",
    };
    if !known.is_empty() {
        return known.into();
    }
    let mut numbers: Vec<u64> = Vec::new();
    let mut value = 0_u64;
    for byte in oid {
        value = value.wrapping_shl(7) | (byte & 0x7f) as u64;
        if byte & 0x80 != 0 {
            continue;
        }
        if numbers.is_empty() {
            let first = (value / 40).min(2);
            numbers.extend([first, value - first * 40]);
        } else {
            numbers.push(value);
        }
        value = 0;
    }
    let written: Vec<String> = numbers.iter().map(u64::to_string).collect();
    written.join(".")
}

/// Decodes an ASN.1 string value (`BMPString` as UTF-16BE, others as lossy UTF-8) and strips control characters.
fn text(tag: u8, contents: &[u8]) -> String {
    let read: String = if tag == 0x1e {
        let units = contents
            .chunks_exact(2)
            .map(|pair| u16::from_be_bytes([pair[0], pair[1]]));
        char::decode_utf16(units)
            .filter_map(|unit| unit.ok())
            .collect()
    } else {
        String::from_utf8_lossy(contents).into_owned()
    };
    read.chars().filter(|found| !found.is_control()).collect()
}

/// Formats an ASN.1 `Name` (`SEQUENCE OF RelativeDistinguishedName`) in slash-delimited grid format.
fn name(mut parts: &[u8]) -> Option<String> {
    let mut written = String::new();
    while !parts.is_empty() {
        let (mut set, rest) = expect(parts, SET)?;
        parts = rest;
        while !set.is_empty() {
            let (pair, rest) = expect(set, SEQUENCE)?;
            set = rest;
            let (oid, value) = expect(pair, OBJECT)?;
            let (tag, contents, _) = item(value)?;
            written.push_str(&format!("/{}={}", attribute(oid), text(tag, contents)));
        }
    }
    Some(written)
}

/// Maximum ASN.1 nesting depth accepted by [`ber_to_der`].
const MAX_BER_DEPTH: usize = 32;

/// Normalizes a BER-encoded ASN.1 structure (including indefinite-length elements and constructed
/// `OCTET STRING`s commonly emitted in PKCS #12 files) into definite-length DER.
pub(crate) fn ber_to_der(bytes: &[u8]) -> Option<Vec<u8>> {
    let (der, rest) = normalize_ber(bytes, 0)?;
    rest.is_empty().then_some(der)
}

fn normalize_ber(bytes: &[u8], depth: usize) -> Option<(Vec<u8>, &[u8])> {
    if depth > MAX_BER_DEPTH {
        return None;
    }
    let (&tag, rest) = bytes.split_first()?;
    // High-tag-number form is not used in X.509 or PKCS #12.
    if tag & 0x1f == 0x1f {
        return None;
    }
    let (&first, rest) = rest.split_first()?;
    let constructed = tag & 0x20 != 0;
    if first == 0x80 {
        if !constructed {
            return None;
        }
        let mut cursor = rest;
        let mut inner = Vec::new();
        loop {
            if let Some(after) = cursor.strip_prefix(&[0x00, 0x00]) {
                return Some((finish_ber_constructed(tag, &inner)?, after));
            }
            let (child, next) = normalize_ber(cursor, depth + 1)?;
            inner.extend_from_slice(&child);
            cursor = next;
        }
    }
    let (length, rest) = if first < 0x80 {
        (first as usize, rest)
    } else {
        let count = (first & 0x7f) as usize;
        if count > 4 || rest.len() < count {
            return None;
        }
        let (digits, rest) = rest.split_at(count);
        let length = digits
            .iter()
            .fold(0_usize, |sum, digit| sum << 8 | *digit as usize);
        (length, rest)
    };
    if rest.len() < length {
        return None;
    }
    let (contents, after) = rest.split_at(length);
    if !constructed {
        return Some((wrap(tag, contents), after));
    }
    let mut cursor = contents;
    let mut inner = Vec::with_capacity(contents.len());
    while !cursor.is_empty() {
        let (child, next) = normalize_ber(cursor, depth + 1)?;
        inner.extend_from_slice(&child);
        cursor = next;
    }
    Some((finish_ber_constructed(tag, &inner)?, after))
}

/// Converts a constructed `OCTET STRING` (`0x24`) into a primitive `OCTET STRING` (`0x04`);
/// all other constructed elements are wrapped with their original tag.
fn finish_ber_constructed(tag: u8, children: &[u8]) -> Option<Vec<u8>> {
    if tag == 0x24 {
        let mut flat = Vec::new();
        let mut cursor = children;
        while !cursor.is_empty() {
            let (chunk, next) = expect(cursor, OCTETS)?;
            flat.extend_from_slice(chunk);
            cursor = next;
        }
        Some(wrap(OCTETS, &flat))
    } else {
        Some(wrap(tag, children))
    }
}

/// Number of days in a calendar month under the proleptic Gregorian calendar.
fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Computes the number of days from the UNIX epoch (1970-01-01) to a proleptic Gregorian date.
fn days(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let of_era = year.rem_euclid(400);
    let of_year = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    era * 146097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719468
}

/// Parses a DER `UTCTime` (`0x17`, `YYMMDDHHMMSSZ`) or `GeneralizedTime` (`0x18`, `YYYYMMDDHHMMSSZ`)
/// into seconds since the UNIX epoch.
pub(crate) fn time(tag: u8, contents: &[u8]) -> Option<i64> {
    let digits = contents.strip_suffix(b"Z")?;
    if !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let number = |from: usize, count: usize| -> Option<i64> {
        let part = digits.get(from..from + count)?;
        std::str::from_utf8(part).ok()?.parse().ok()
    };
    let (year, at) = match (tag, digits.len()) {
        (0x17, 12) => {
            let short = number(0, 2)?;
            (
                if short < 50 {
                    2000 + short
                } else {
                    1900 + short
                },
                2,
            )
        }
        (0x18, 14) => (number(0, 4)?, 4),
        _ => return None,
    };
    let (month, day) = (number(at, 2)?, number(at + 2, 2)?);
    let (hour, minute, second) = (number(at + 4, 2)?, number(at + 6, 2)?, number(at + 8, 2)?);
    if !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    Some(days(year, month, day) * 86400 + hour * 3600 + minute * 60 + second)
}

/// Extracts `(oid_bytes, remaining_extension_fields)` pairs from an X.509 v3 `[3] Extensions` block.
fn extensions(mut fields: &[u8]) -> Vec<(&[u8], &[u8])> {
    let mut found = Vec::new();
    while let Some((tag, contents, rest)) = item(fields) {
        fields = rest;
        if tag != 0xa3 {
            continue;
        }
        let Some((mut listed, _)) = expect(contents, SEQUENCE) else {
            break;
        };
        while let Some((extension, rest)) = expect(listed, SEQUENCE) {
            listed = rest;
            found.extend(expect(extension, OBJECT));
        }
    }
    found
}

/// Extracts and validates the leading Virtual Organisation identifier from a VOMS FQAN.
///
/// Requires a leading `/`, an initial ASCII alphanumeric character, only `[A-Za-z0-9._-]`, and
/// length at most `LONGEST_ORGANISATION`.
fn organisation(name: &[u8]) -> Option<String> {
    let first = name
        .strip_prefix(b"/")?
        .split(|byte| *byte == b'/')
        .next()?;
    let allowed = |byte: &u8| byte.is_ascii_alphanumeric() || b"._-".contains(byte);
    let sound = first.first().is_some_and(u8::is_ascii_alphanumeric)
        && first.len() <= LONGEST_ORGANISATION
        && first.iter().all(allowed);
    sound.then(|| String::from_utf8_lossy(first).into_owned())
}

/// Extracts raw FQAN octet strings from the `IetfAttrSyntax` values of VOMS attributes (`NAMES`).
fn names(mut attributes: &[u8]) -> Option<Vec<&[u8]>> {
    let mut found = Vec::new();
    while !attributes.is_empty() {
        let (attribute, rest) = expect(attributes, SEQUENCE)?;
        attributes = rest;
        let (oid, values) = expect(attribute, OBJECT)?;
        if oid != NAMES {
            continue;
        }
        let (mut values, _) = expect(values, SET)?;
        while !values.is_empty() {
            let (mut syntax, rest) = expect(values, SEQUENCE)?;
            values = rest;
            if let Some((0xa0, _, rest)) = item(syntax) {
                syntax = rest;
            }
            let (mut listed, _) = expect(syntax, SEQUENCE)?;
            while !listed.is_empty() {
                let (tag, contents, rest) = item(listed)?;
                listed = rest;
                if tag == OCTETS && found.len() < MOST_NAMES {
                    found.push(contents);
                }
            }
        }
    }
    Some(found)
}

/// Parses VOMS attributes from the remainder of a VOMS extension `SEQUENCE` (after its OID).
///
/// Per OGF GFD-I.182 Section 4.1.2, only the first Attribute Certificate in the `ACSeq` list is
/// evaluated, corresponding to the user's primary Virtual Organisation.
fn attributes(after: &[u8]) -> Option<Attributes> {
    let after = match item(after)? {
        (BOOLEAN, _, rest) => rest,
        _ => after,
    };
    let (value, _) = expect(after, OCTETS)?;
    let (lists, _) = expect(value, SEQUENCE)?;
    let (list, _) = expect(lists, SEQUENCE)?;
    let (certificate, _) = expect(list, SEQUENCE)?;
    let (info, _) = expect(certificate, SEQUENCE)?;
    let (_version, info) = expect(info, INTEGER)?;
    let (_holder, info) = expect(info, SEQUENCE)?;
    let (_, _issuer, info) = item(info)?;
    let (_signature, info) = expect(info, SEQUENCE)?;
    let (_serial, info) = expect(info, INTEGER)?;
    let (validity, info) = expect(info, SEQUENCE)?;
    let (listed, _) = expect(info, SEQUENCE)?;
    let (from, validity) = expect(validity, GENERALIZED_TIME)?;
    let (until, _) = expect(validity, GENERALIZED_TIME)?;
    let raw = names(listed)?;
    let shown = |name: &&[u8]| -> String {
        let visible = text(OCTETS, name);
        visible.chars().take(LONGEST_NAME).collect()
    };
    Some(Attributes {
        organisation: organisation(raw.first()?)?,
        names: raw.iter().map(shown).collect(),
        not_before: time(GENERALIZED_TIME, from)?,
        not_after: time(GENERALIZED_TIME, until)?,
    })
}

/// Parses the subject, issuer, validity interval, proxy indicator, and VOMS attributes of a
/// DER-encoded X.509 certificate. Returns `None` if the structure is malformed or unsupported.
pub fn read(der: &[u8]) -> Option<Certificate> {
    let (certificate, _) = expect(der, SEQUENCE)?;
    let (mut fields, _) = expect(certificate, SEQUENCE)?;
    if let Some((0xa0, _, rest)) = item(fields) {
        fields = rest;
    }
    let (_, _, fields) = item(fields)?;
    let (_, fields) = expect(fields, SEQUENCE)?;
    let (issuer, fields) = expect(fields, SEQUENCE)?;
    let (validity, fields) = expect(fields, SEQUENCE)?;
    let (subject, fields) = expect(fields, SEQUENCE)?;
    let (first, from, validity) = item(validity)?;
    let (second, until, _) = item(validity)?;
    let subject = name(subject)?;
    let legacy = ["/cn=proxy", "/cn=limited proxy"]
        .iter()
        .any(|last| subject.to_lowercase().ends_with(last));
    let extensions = extensions(fields);
    let held = extensions.iter().find(|(oid, _)| *oid == VOMS);
    Some(Certificate {
        issuer: name(issuer)?,
        not_before: time(first, from)?,
        not_after: time(second, until)?,
        proxy: legacy || extensions.iter().any(|(oid, _)| PROXY.contains(oid)),
        attributes: held.and_then(|(_, after)| attributes(after)),
        subject,
    })
}

/// Returns `true` if `bytes` encodes exactly one complete DER `SEQUENCE` with no trailing data.
pub fn whole(bytes: &[u8]) -> bool {
    matches!(item(bytes), Some((SEQUENCE, _, [])))
}

/// Encodes `contents` as a definite-length DER TLV element with tag `tag`.
pub(crate) fn wrap(tag: u8, contents: &[u8]) -> Vec<u8> {
    let length = contents.len().to_be_bytes();
    let digits = &length[length.iter().position(|&b| b != 0).unwrap_or(length.len())..];
    let mut out = vec![tag];
    match contents.len() {
        0..0x80 => out.push(contents.len() as u8),
        _ => {
            out.push(0x80 | digits.len() as u8);
            out.extend(digits);
        }
    }
    out.extend(contents);
    out
}

/// Raw DER slices extracted from an issuer certificate for constructing a proxy certificate.
pub(crate) struct Parts<'a> {
    /// Complete DER-encoded `subject` `SEQUENCE` (including tag and length).
    pub subject: &'a [u8],
    /// Issuer `NotBefore` timestamp in seconds since the UNIX epoch.
    pub not_before: i64,
    /// Issuer `NotAfter` timestamp in seconds since the UNIX epoch.
    pub not_after: i64,
    /// Complete DER-encoded `SubjectPublicKeyInfo` `SEQUENCE` (including tag and length).
    pub spki: &'a [u8],
    /// Contents of the `SubjectPublicKeyInfo` `BIT STRING` (excluding the leading unused-bits octet).
    pub public: &'a [u8],
    /// OID content bytes of `tbsCertificate.signature`.
    pub algorithm: &'a [u8],
    /// First octet of the issuer's `KeyUsage` bit string, if present.
    pub uses: Option<u8>,
}

/// Returns the DER-encoded `AlgorithmIdentifier` for `rsaEncryption` (`1.2.840.113549.1.1.1`) with `NULL` parameters.
pub(crate) fn rsa() -> Vec<u8> {
    const RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
    wrap(SEQUENCE, &[wrap(OBJECT, RSA), vec![0x05, 0]].concat())
}

/// X.509 `KeyUsage` extension OID (`2.5.29.15`).
pub(crate) const KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];

/// Parses the first octet of a `KeyUsage` `BIT STRING` from the remainder of its extension `SEQUENCE`.
fn uses(after: &[u8]) -> Option<u8> {
    let after = match item(after) {
        Some((BOOLEAN, _, rest)) => rest,
        _ => after,
    };
    let (value, _) = expect(after, OCTETS)?;
    let (bits, _) = expect(value, 0x03)?;
    let (&unused, body) = bits.split_first()?;
    if unused > 7 {
        return None;
    }
    Some(body.first().copied().unwrap_or(0))
}

/// Extracts the raw certificate fields required by [`crate::make::proxy`] and key matching from DER-encoded bytes.
pub(crate) fn parts(der: &[u8]) -> Option<Parts<'_>> {
    let (certificate, _) = expect(der, SEQUENCE)?;
    let (mut fields, _) = expect(certificate, SEQUENCE)?;
    if let Some((0xa0, _, rest)) = item(fields) {
        fields = rest;
    }
    let (_, _, fields) = item(fields)?;
    let (algorithm, fields) = expect(fields, SEQUENCE)?;
    let (algorithm, _) = expect(algorithm, OBJECT)?;
    let (_, fields) = expect(fields, SEQUENCE)?;
    let (validity, fields) = expect(fields, SEQUENCE)?;
    let (_, after) = expect(fields, SEQUENCE)?;
    let subject = &fields[..fields.len() - after.len()];
    let (from_tag, from, validity) = item(validity)?;
    let (until_tag, until, _) = item(validity)?;
    let (key, after_spki) = expect(after, SEQUENCE)?;
    let spki = &after[..after.len() - after_spki.len()];
    let (_, key) = expect(key, SEQUENCE)?;
    let (bits, _) = expect(key, 0x03)?;
    let (0, public) = bits.split_first()? else {
        return None;
    };
    let not_before = time(from_tag, from)?;
    let not_after = time(until_tag, until)?;
    let held = extensions(after);
    let uses = held
        .iter()
        .find(|(oid, _)| *oid == KEY_USAGE)
        .and_then(|(_, after)| uses(after));
    Some(Parts {
        subject,
        not_before,
        not_after,
        spki,
        public,
        algorithm,
        uses,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Wrap contents in a tag and a length.
    fn wrap(tag: u8, contents: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if contents.len() < 0x80 {
            out.push(contents.len() as u8);
        } else {
            out.extend([0x82, (contents.len() >> 8) as u8, contents.len() as u8]);
        }
        out.extend(contents);
        out
    }

    /// Write a name of common names.
    fn named(parts: &[&str]) -> Vec<u8> {
        let parts = parts.iter().flat_map(|part| {
            let pair = [
                wrap(OBJECT, &[0x55, 0x04, 0x03]),
                wrap(0x0c, part.as_bytes()),
            ]
            .concat();
            wrap(SET, &wrap(SEQUENCE, &pair))
        });
        wrap(SEQUENCE, &parts.collect::<Vec<u8>>())
    }

    /// Write a certificate with the fields the reader looks at and nothing after them.
    fn certificate(subject: &[&str], extension: Option<&[u8]>) -> Vec<u8> {
        let named = extension.map(|oid| wrap(SEQUENCE, &wrap(OBJECT, oid)));
        carrying(subject, &named.unwrap_or_default())
    }

    /// Write a certificate carrying the extensions given, already encoded one after another.
    fn carrying(subject: &[&str], extensions: &[u8]) -> Vec<u8> {
        let validity = [wrap(0x17, b"260101000000Z"), wrap(0x18, b"20500102030405Z")].concat();
        let mut fields = [
            wrap(0xa0, &wrap(0x02, &[2])),
            wrap(0x02, &[7]),
            wrap(SEQUENCE, &[]),
            named(&["Authority"]),
            wrap(SEQUENCE, &validity),
            named(subject),
            wrap(SEQUENCE, &[]),
        ]
        .concat();
        if !extensions.is_empty() {
            fields.extend(wrap(0xa3, &wrap(SEQUENCE, extensions)));
        }
        wrap(SEQUENCE, &wrap(SEQUENCE, &fields))
    }

    /// Write one attribute certificate holding the names given, as a VOMS server lays it out.
    fn attribute_certificate(names: &[&[u8]]) -> Vec<u8> {
        let listed: Vec<u8> = names.iter().flat_map(|name| wrap(OCTETS, name)).collect();
        let authority = wrap(0xa0, &wrap(0x86, b"cms://voms.example:15000"));
        let syntax = wrap(SEQUENCE, &[authority, wrap(SEQUENCE, &listed)].concat());
        let group = [wrap(OBJECT, NAMES), wrap(SET, &syntax)].concat();
        let other = [wrap(OBJECT, &[0x55, 0x04, 0x48]), wrap(SET, &[])].concat();
        let validity = [
            wrap(GENERALIZED_TIME, b"20261006142406Z"),
            wrap(GENERALIZED_TIME, b"20261013142406Z"),
        ]
        .concat();
        let info = [
            wrap(INTEGER, &[1]),
            wrap(SEQUENCE, &wrap(0xa0, &[])),
            wrap(0xa0, &wrap(SEQUENCE, &[])),
            wrap(SEQUENCE, &[]),
            wrap(INTEGER, &[9]),
            wrap(SEQUENCE, &validity),
            wrap(
                SEQUENCE,
                &[wrap(SEQUENCE, &other), wrap(SEQUENCE, &group)].concat(),
            ),
            wrap(SEQUENCE, &[]),
        ]
        .concat();
        wrap(
            SEQUENCE,
            &[wrap(SEQUENCE, &info), wrap(SEQUENCE, &[])].concat(),
        )
    }

    /// Write the VOMS extension around attribute certificates, with the proxy extension.
    fn voms(certificates: &[Vec<u8>], critical: bool) -> Vec<u8> {
        let lists = wrap(SEQUENCE, &wrap(SEQUENCE, &certificates.concat()));
        let mut extension = wrap(OBJECT, VOMS);
        if critical {
            extension.extend(wrap(BOOLEAN, &[0]));
        }
        extension.extend(wrap(OCTETS, &lists));
        let proxy = wrap(SEQUENCE, &wrap(OBJECT, PROXY[0]));
        [proxy, wrap(SEQUENCE, &extension)].concat()
    }

    /// Read the attributes of a certificate whose one attribute certificate holds these names.
    fn held(names: &[&[u8]]) -> Option<Attributes> {
        let extensions = voms(&[attribute_certificate(names)], false);
        read(&carrying(&["Someone", "1"], &extensions))?.attributes
    }

    #[test]
    /// Names, both time forms, and each way a proxy is marked are read.
    fn the_facts_of_a_certificate_are_read() {
        let plain = read(&certificate(&["Some\u{7}one", "1234"], None)).unwrap();
        assert_eq!(plain.subject, "/CN=Someone/CN=1234");
        assert_eq!(plain.issuer, "/CN=Authority");
        assert_eq!(plain.not_before, 1767225600);
        assert_eq!(plain.not_after, 2524705445);
        assert!(!plain.proxy);
        assert_eq!(
            attribute(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x02]),
            "1.2.840.113549.1.9.2"
        );
        assert_eq!(attribute(&[0x55, 0x04, 0x05]), "serialNumber");
        for oid in PROXY {
            assert!(
                read(&certificate(&["Someone", "1"], Some(oid)))
                    .unwrap()
                    .proxy
            );
        }
        assert!(
            read(&certificate(&["Someone", "limited proxy"], None))
                .unwrap()
                .proxy
        );
        assert!(
            !read(&certificate(&["x"], Some(&[0x55, 0x1d, 0x0f])))
                .unwrap()
                .proxy
        );
    }

    #[test]
    /// The organisation, every name, and the attributes' own validity are read, from the
    /// first attribute certificate when there are several.
    fn the_voms_attributes_are_read() {
        let cms: [&[u8]; 2] = [
            b"/cms/Role=NULL/Capability=NULL",
            b"/cms/us\x07cms/Role=NULL",
        ];
        let first = attribute_certificate(&cms);
        let second = attribute_certificate(&[b"/atlas/Role=NULL"]);
        for critical in [false, true] {
            let extensions = voms(&[first.clone(), second.clone()], critical);
            let read = read(&carrying(&["Someone", "1"], &extensions)).unwrap();
            assert!(read.proxy);
            let attributes = read.attributes.unwrap();
            assert_eq!(attributes.organisation, "cms");
            assert_eq!(
                attributes.names,
                ["/cms/Role=NULL/Capability=NULL", "/cms/uscms/Role=NULL"]
            );
            assert_eq!(attributes.not_before, 1791296646);
            assert_eq!(attributes.not_after, 1791901446);
        }
        assert_eq!(
            held(&[b"/vo.example-1_x.org"]).unwrap().organisation,
            "vo.example-1_x.org"
        );
        assert!(read(&certificate(&["x"], None))
            .unwrap()
            .attributes
            .is_none());
    }

    #[test]
    /// An organisation that is not written as organisations are gives no attributes at all.
    fn an_odd_organisation_is_refused() {
        let long = [b"/".as_slice(), &[b'a'; LONGEST_ORGANISATION + 1]].concat();
        let odd: [&[u8]; 10] = [
            b"cms/Role=NULL",
            b"/",
            b"//cms",
            b"/c\x07ms/Role=NULL",
            b"/cms\n/Role=NULL",
            b"/cms atlas",
            b"/-cms",
            b"/cms;rm",
            "/cm\u{202e}s".as_bytes(),
            &long,
        ];
        for name in odd {
            assert_eq!(held(&[name, b"/cms"]), None, "{name:?}");
        }
        assert_eq!(held(&[]), None);
        let long = [b"/cms/".as_slice(), &[b'a'; 2 * LONGEST_NAME]].concat();
        assert_eq!(held(&[&long]).unwrap().names[0].len(), LONGEST_NAME);
    }

    #[test]
    /// A VOMS extension that is cut off or bent leaves the certificate readable, without
    /// attributes or with ones that still pass every check, and never panics.
    fn a_damaged_voms_extension_gives_no_attributes() {
        let certificate = attribute_certificate(&[b"/cms/Role=NULL"]);
        let lists = wrap(SEQUENCE, &wrap(SEQUENCE, &certificate));
        let proxy = wrap(SEQUENCE, &wrap(OBJECT, PROXY[0]));
        for length in 0..lists.len() {
            let cut = [wrap(OBJECT, VOMS), wrap(OCTETS, &lists[..length])].concat();
            let extensions = [proxy.clone(), wrap(SEQUENCE, &cut)].concat();
            let read = read(&carrying(&["Someone", "1"], &extensions)).unwrap();
            assert!(read.proxy);
            assert_eq!(read.attributes, None, "{length} bytes");
        }
        for seed in 0..=255_u8 {
            for at in 0..lists.len() {
                let mut bent = lists.clone();
                bent[at] ^= seed | 1;
                let value = [wrap(OBJECT, VOMS), wrap(OCTETS, &bent)].concat();
                let read = read(&carrying(&["Someone"], &wrap(SEQUENCE, &value))).unwrap();
                if let Some(attributes) = read.attributes {
                    assert!(
                        organisation(format!("/{}", attributes.organisation).as_bytes()).is_some()
                    );
                }
            }
            let noise: Vec<u8> = (0..120_u32)
                .map(|at| seed.wrapping_mul(at as u8 ^ 0x5b))
                .collect();
            let value = [wrap(OBJECT, VOMS), wrap(OCTETS, &noise)].concat();
            let read = read(&carrying(&["Someone"], &wrap(SEQUENCE, &value))).unwrap();
            assert_eq!(read.attributes, None);
        }
        let empty = wrap(SEQUENCE, &wrap(OBJECT, VOMS));
        assert_eq!(read(&carrying(&["x"], &empty)).unwrap().attributes, None);
    }

    #[test]
    /// Cut-off and meaningless bytes give no certificate and never a panic.
    fn truncated_and_garbage_bytes_are_refused() {
        let whole = certificate(&["Someone"], Some(PROXY[0]));
        for length in 0..whole.len() {
            assert!(read(&whole[..length]).is_none(), "{length} bytes");
        }
        for seed in 0..=255_u8 {
            let noise: Vec<u8> = (0..200_u32)
                .map(|at| seed.wrapping_mul(at as u8 ^ 0x5b))
                .collect();
            let _ = read(&noise);
            let mut bent = whole.clone();
            let at = seed as usize % bent.len();
            bent[at] ^= seed | 1;
            let _ = read(&bent);
        }
        assert!(read(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff]).is_none());
        assert!(time(0x17, b"261301000000Z").is_none());
        assert!(time(0x17, b"2601010000Z").is_none());
        assert!(time(0x17, b"260101000099Z").is_none(), "second > 60");
        assert!(time(0x17, b"250229000000Z").is_none(), "non-leap Feb 29");
        assert!(time(0x17, b"260431000000Z").is_none(), "Apr 31");
        assert!(time(0x17, b"240229000000Z").is_some(), "leap Feb 29");
    }

    #[test]
    fn ber_indefinite_length_and_constructed_octets_normalize_to_der() {
        // Indefinite-length SEQUENCE containing an indefinite-length constructed OCTET STRING
        // made of two primitive OCTET STRING chunks ("ab" and "cd").
        let ber = [
            0x30, 0x80, // SEQUENCE (indefinite)
            0x24, 0x80, // constructed OCTET STRING (indefinite)
            0x04, 0x02, b'a', b'b', // chunk 1
            0x04, 0x02, b'c', b'd', // chunk 2
            0x00, 0x00, // EOC for OCTET STRING
            0x02, 0x01, 0x03, // INTEGER 3
            0x00, 0x00, // EOC for SEQUENCE
        ];
        let der = ber_to_der(&ber).unwrap();
        let expected = wrap(SEQUENCE, &[wrap(OCTETS, b"abcd"), wrap(INTEGER, &[3])].concat());
        assert_eq!(der, expected);
        // Unterminated indefinite-length SEQUENCE is rejected.
        assert!(ber_to_der(&[0x30, 0x80, 0x02, 0x01, 0x01]).is_none());
        // Excessive nesting depth is rejected without stack overflow.
        let mut deep = Vec::new();
        for _ in 0..40 {
            deep.extend_from_slice(&[0x30, 0x80]);
        }
        for _ in 0..40 {
            deep.extend_from_slice(&[0x00, 0x00]);
        }
        assert!(ber_to_der(&deep).is_none());
    }
}
