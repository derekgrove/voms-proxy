//! Read the few facts of an X.509 certificate a proxy's status shows: who it names, who issued
//! it, when it is valid, whether it is a proxy certificate, and which VOMS attributes it holds.
//!
//! Written from the structure in RFC 5280 section 4.1, the proxy extension of RFC 3820, the
//! attribute certificate of RFC 5755 section 4.1, and the VOMS attribute certificate format
//! (GFD-I.182, sections 3.4.1 and 4.1); nothing here decides trust, and no certificate or VOMS
//! library was read or copied. `rustls` cannot be asked: it refuses a proxy certificate for
//! its critical extension.
//! Documentation: <https://www.rfc-editor.org/rfc/rfc5280#section-4.1>;
//! <https://www.rfc-editor.org/rfc/rfc3820#section-3.8>;
//! <https://www.rfc-editor.org/rfc/rfc5755#section-4.1>;
//! <https://www.ogf.org/documents/GFD.182.pdf>
//! Limits: the signature of the VOMS server on the attributes is not checked, so what is read
//! is what the proxy claims and is for telling the user, never for granting anything.
//! The bytes come from a file another program wrote, so every step is bounds-checked and a
//! certificate that is not understood is reported as such, never guessed at.

/// What a status reads from one certificate.
#[derive(Clone, Debug, PartialEq)]
pub struct Certificate {
    /// The subject, as grid tools write it: `/DC=ch/DC=cern/CN=someone`.
    pub subject: String,
    pub issuer: String,
    /// Seconds since 1970.
    pub not_before: i64,
    pub not_after: i64,
    /// Whether it carries the proxy extension, or is named as a legacy proxy.
    pub proxy: bool,
    /// None when the certificate carries no VOMS attributes that could be read.
    pub attributes: Option<Attributes>,
}

/// The VOMS attributes a proxy certificate carries.
#[derive(Clone, Debug, PartialEq)]
pub struct Attributes {
    /// The virtual organisation, e.g. `cms`.
    pub organisation: String,
    /// Every attribute as written, e.g. `/cms/Role=NULL/Capability=NULL`.
    pub names: Vec<String>,
    /// Seconds since 1970.
    pub not_before: i64,
    pub not_after: i64,
}

pub(crate) const SEQUENCE: u8 = 0x30;
pub(crate) const SET: u8 = 0x31;
pub(crate) const OBJECT: u8 = 0x06;
pub(crate) const INTEGER: u8 = 0x02;
pub(crate) const OCTETS: u8 = 0x04;
pub(crate) const BOOLEAN: u8 = 0x01;
pub(crate) const GENERALIZED_TIME: u8 = 0x18;
/// The extension holding VOMS attribute certificates: 1.3.6.1.4.1.8005.100.100.5.
pub(crate) const VOMS: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0xbe, 0x45, 0x64, 0x64, 0x05];
/// The attribute holding a VOMS member's groups and roles: 1.3.6.1.4.1.8005.100.100.4.
const NAMES: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0xbe, 0x45, 0x64, 0x64, 0x04];
/// The longest organisation name and attribute shown, and the most attributes kept.
const LONGEST_ORGANISATION: usize = 128;
const LONGEST_NAME: usize = 512;
const MOST_NAMES: usize = 256;
/// The proxy extension of RFC 3820, and the one of the draft before it.
pub(crate) const PROXY: [&[u8]; 2] = [
    &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x0e],
    &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x9b, 0x50, 0x01, 0x81, 0x5e],
];

/// Split the first value off some bytes: its tag, its contents, and what follows it.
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

/// Take the next value when it has the tag wanted.
pub(crate) fn expect(bytes: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (found, contents, rest) = item(bytes)?;
    (found == tag).then_some((contents, rest))
}

/// The short name of an attribute a subject is written with, or its numbers.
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

/// Read a name's text, leaving out anything that is not a visible character.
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

/// Write a name the way grid tools do, one `/KEY=value` for each part in order.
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

/// Days from 1970 to a date of the calendar in use.
fn days(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let of_era = year.rem_euclid(400);
    let of_year = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    era * 146097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719468
}

/// Read a time written as `YYMMDDHHMMSSZ` or `YYYYMMDDHHMMSSZ`, as seconds since 1970.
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
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 {
        return None;
    }
    Some(days(year, month, day) * 86400 + hour * 3600 + minute * 60 + second.min(60))
}

/// List a certificate's extensions, each as its name and what follows the name.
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

/// Take the organisation an attribute begins with, when it is written as organisations are:
/// letters, digits, `.`, `-` and `_`, beginning with a letter or digit, and of a sane length.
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

/// Collect the groups and roles from an attribute certificate's attributes, as raw bytes.
/// Each attribute is a name and a set of values; a value of the VOMS attribute is an optional
/// authority followed by the list of names (IetfAttrSyntax).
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

/// Read the VOMS attributes from what follows the name of the extension that holds them: an
/// optional criticality, then an OCTET STRING holding a list of lists of attribute
/// certificates. Only the first attribute certificate is read: it is the user's default
/// organisation, and the one a reader that takes a single one must take (GFD-I.182 4.1.2).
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

/// Read one certificate's subject, issuer, and validity from its DER bytes.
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

/// Whether some bytes are exactly one SEQUENCE.
pub fn whole(bytes: &[u8]) -> bool {
    matches!(item(bytes), Some((SEQUENCE, _, [])))
}

/// Write one value: its tag, its length, and its contents.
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

/// What a proxy is made from in the certificate it is made from, as the certificate holds it.
pub(crate) struct Parts<'a> {
    /// The subject, its tag and length included.
    pub subject: &'a [u8],
    pub not_after: i64,
    /// The public key: the contents of the key's bit string (for RSA, an RSAPublicKey).
    pub public: &'a [u8],
    /// The contents of the signature algorithm's identifier.
    pub algorithm: &'a [u8],
    /// The first byte of the key usage bits, when the certificate states them.
    pub uses: Option<u8>,
}

/// The identifier of an RSA key, rsaEncryption with no parameters.
pub(crate) fn rsa() -> Vec<u8> {
    const RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
    wrap(SEQUENCE, &[wrap(OBJECT, RSA), vec![0x05, 0]].concat())
}

/// The key usage extension, 2.5.29.15.
pub(crate) const KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];

/// The first byte of a key usage extension's bits, from what follows its name.
fn uses(after: &[u8]) -> Option<u8> {
    let after = match item(after) {
        Some((BOOLEAN, _, rest)) => rest,
        _ => after,
    };
    let (value, _) = expect(after, OCTETS)?;
    let (bits, _) = expect(value, 0x03)?;
    Some(bits.get(1).copied().unwrap_or(0))
}

/// Read the parts a proxy is made from out of a certificate's DER bytes.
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
    let (_, _, validity) = item(validity)?;
    let (tag, until, _) = item(validity)?;
    let (key, _) = expect(after, SEQUENCE)?;
    let (_, key) = expect(key, SEQUENCE)?;
    let (bits, _) = expect(key, 0x03)?;
    let (0, public) = bits.split_first()? else {
        return None;
    };
    let not_after = time(tag, until)?;
    let held = extensions(after);
    let uses = held
        .iter()
        .find(|(oid, _)| *oid == KEY_USAGE)
        .and_then(|(_, after)| uses(after));
    Some(Parts {
        subject,
        not_after,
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
    }
}
