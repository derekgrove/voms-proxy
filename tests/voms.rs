//! What a proxy's status says of its VOMS attributes: which experiment they are for, when
//! they end, and what is said when they end before the proxy or cannot be read.
//!
//! Every certificate, key, and attribute certificate is made when a test runs; none is
//! committed, and none is taken from a real proxy. The attribute certificate is assembled by
//! hand in the layout of RFC 5755 section 4.1 and GFD-I.182 section 4.1, and is not signed:
//! the reader shows what a proxy states and decides nothing by it.

use rcgen::{CertificateParams, CustomExtension, DnType, IsCa, Issuer, KeyPair};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use voms_proxy::{self as proxy, Credentials, Places, Status};

/// The proxy extension of RFC 3820, and contents that say the proxy inherits every right.
const PROXY_EXTENSION: [u64; 9] = [1, 3, 6, 1, 5, 5, 7, 1, 14];
const INHERIT_ALL: [u8; 14] = [
    0x30, 0x0c, 0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x15, 0x01,
];
/// The extension that holds VOMS attribute certificates.
const VOMS_EXTENSION: [u64; 10] = [1, 3, 6, 1, 4, 1, 8005, 100, 100, 5];
/// The attribute that holds a member's groups and roles, 1.3.6.1.4.1.8005.100.100.4, encoded.
const NAMES: [u8; 10] = [0x2b, 0x06, 0x01, 0x04, 0x01, 0xbe, 0x45, 0x64, 0x64, 0x04];
const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const OCTETS: u8 = 0x04;

/// A folder of this test's own that is removed when the test ends.
struct Scratch(PathBuf);

impl Scratch {
    /// Make an empty folder under the system's temporary directory.
    fn new(name: &str) -> Self {
        let folder =
            std::env::temp_dir().join(format!("voms-proxy-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        Self(folder)
    }

    /// Write a file only its owner can read, as grid tools write a proxy, and return its path.
    fn private(&self, name: &str, text: &str) -> String {
        let path = self.0.join(name);
        std::fs::write(&path, text).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        path.to_string_lossy().into_owned()
    }
}

impl Drop for Scratch {
    /// Remove the folder and everything written into it.
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Wrap contents in a DER tag and length.
fn wrap(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match contents.len() {
        short @ 0..=0x7f => out.push(short as u8),
        long => out.extend([0x82, (long >> 8) as u8, long as u8]),
    }
    out.extend(contents);
    out
}

/// Seconds since 1970 at some hours from now, earlier when the number is negative.
fn seconds(hours: i64) -> i64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    now.as_secs() as i64 + hours * 3600
}

/// The date and time of some seconds since 1970, as year, month, day, hour, minute, second.
fn calendar(seconds: i64) -> [i64; 6] {
    let (days, rest) = (seconds.div_euclid(86400), seconds.rem_euclid(86400));
    let shifted = days + 719468;
    let (era, day) = (shifted.div_euclid(146097), shifted.rem_euclid(146097));
    let year = (day - day / 1460 + day / 36524 - day / 146096) / 365;
    let within = day - (365 * year + year / 4 - year / 100);
    let month = (5 * within + 2) / 153;
    let date = within - (153 * month + 2) / 5 + 1;
    let (month, year) = match month < 10 {
        true => (month + 3, year + era * 400),
        false => (month - 9, year + era * 400 + 1),
    };
    [year, month, date, rest / 3600, rest % 3600 / 60, rest % 60]
}

/// A time as an attribute certificate writes it: `YYYYMMDDHHMMSSZ`.
fn generalized(seconds: i64) -> Vec<u8> {
    let [year, month, day, hour, minute, second] = calendar(seconds);
    let text = format!("{year:04}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z");
    wrap(0x18, text.as_bytes())
}

/// A time as a status writes it.
fn written(seconds: i64) -> String {
    let [year, month, day, hour, minute, second] = calendar(seconds);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// The contents of a VOMS extension: one attribute certificate holding these names, valid
/// between two moments given in seconds since 1970.
fn voms(names: &[&[u8]], from: i64, until: i64) -> Vec<u8> {
    let listed: Vec<u8> = names.iter().flat_map(|name| wrap(OCTETS, name)).collect();
    let authority = wrap(0xa0, &wrap(0x86, b"test://voms.invalid:15000"));
    let syntax = wrap(SEQUENCE, &[authority, wrap(SEQUENCE, &listed)].concat());
    let attribute = [wrap(0x06, &NAMES), wrap(SET, &syntax)].concat();
    let info = [
        wrap(0x02, &[1]),
        wrap(SEQUENCE, &wrap(0xa0, &[])),
        wrap(0xa0, &wrap(SEQUENCE, &[])),
        wrap(SEQUENCE, &[]),
        wrap(0x02, &[7]),
        wrap(SEQUENCE, &[generalized(from), generalized(until)].concat()),
        wrap(SEQUENCE, &wrap(SEQUENCE, &attribute)),
        wrap(SEQUENCE, &[]),
    ]
    .concat();
    let signed = [wrap(SEQUENCE, &info), wrap(SEQUENCE, &[]), wrap(0x03, &[0])].concat();
    wrap(SEQUENCE, &wrap(SEQUENCE, &wrap(SEQUENCE, &signed)))
}

/// A moment some hours from now, earlier when the number is negative.
fn hours(offset: i64) -> SystemTime {
    let span = Duration::from_secs(offset.unsigned_abs() * 3600);
    match offset < 0 {
        true => SystemTime::now() - span,
        false => SystemTime::now() + span,
    }
}

/// Write a proxy file valid from an hour ago for twelve hours, carrying the contents given as
/// its VOMS extension when there are any, and say what its status is.
fn status(name: &str, extension: Option<Vec<u8>>) -> Status {
    let scratch = Scratch::new(name);
    let authority_key = KeyPair::generate().unwrap();
    let mut authority = CertificateParams::default();
    authority.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let common = format!("voms-proxy test authority {name}");
    authority
        .distinguished_name
        .push(DnType::CommonName, common);
    let authority = Issuer::new(authority, authority_key);
    let user_key = KeyPair::generate().unwrap();
    let mut user = CertificateParams::default();
    user.distinguished_name = rcgen::DistinguishedName::new();
    user.distinguished_name
        .push(DnType::OrganizationName, "voms-proxy tests");
    user.distinguished_name
        .push(DnType::OrganizationalUnitName, "Test User");
    let above = user.signed_by(&user_key, &authority).unwrap();
    let key = KeyPair::generate().unwrap();
    let mut params = user.clone();
    params
        .distinguished_name
        .push(DnType::CommonName, "1234567890");
    let mut marked = CustomExtension::from_oid_content(&PROXY_EXTENSION, INHERIT_ALL.into());
    marked.set_criticality(true);
    params.custom_extensions.push(marked);
    if let Some(contents) = extension {
        let held = CustomExtension::from_oid_content(&VOMS_EXTENSION, contents);
        params.custom_extensions.push(held);
    }
    params.not_before = hours(-1).into();
    params.not_after = hours(12).into();
    let certificate = params
        .signed_by(&key, &Issuer::new(user, user_key))
        .unwrap();
    let text = format!(
        "{}{}{}",
        certificate.pem(),
        key.serialize_pem(),
        above.pem()
    );
    let path = scratch.private("x509up", &text);
    let credentials = Credentials::found(Some(path), None, &Places::default());
    let status = proxy::status(&credentials);
    let usable = status
        .usable()
        .then(|| status.organisation.clone())
        .flatten();
    assert_eq!(proxy::organisation(&credentials), usable);
    assert_eq!(
        status.identity.as_deref(),
        Some("/O=voms-proxy tests/OU=Test User")
    );
    status
}

/// The experiment and the end of the attributes are read, and attributes that last as long as
/// the proxy add no warning.
#[test]
fn the_organisation_and_the_end_of_the_attributes_are_read() {
    let names: [&[u8]; 2] = [
        b"/cms/Role=NULL/Capability=NULL",
        b"/cms/uscms/Role=NULL/Capability=NULL",
    ];
    let until = seconds(24);
    let status = status("read", Some(voms(&names, seconds(-1), until)));
    assert_eq!(status.state, "valid");
    assert_eq!(status.organisation.as_deref(), Some("cms"));
    assert_eq!(status.attributes_expire, Some(written(until)));
    assert_eq!(status.warning, None);
    assert!(status.message.contains("is valid for"));
    let described = serde_json::to_value(&status).unwrap();
    assert_eq!(described["organisation"], "cms");
    assert_eq!(described["attributesExpire"], written(until));
}

/// Attributes that end before the proxy leave it valid, with its own expiry, and a warning
/// that names the time they end.
#[test]
fn attributes_that_end_before_the_proxy_are_warned_about() {
    let until = seconds(2);
    let status = status("short", Some(voms(&[b"/cms"], seconds(-1), until)));
    assert_eq!(status.state, "valid");
    assert_eq!(status.organisation.as_deref(), Some("cms"));
    assert_eq!(status.attributes_expire, Some(written(until)));
    let warning = status.warning.unwrap();
    assert!(warning.contains("VOMS attributes end at"), "{warning}");
    assert!(warning.contains(&written(until)), "{warning}");
    assert!(status.seconds_left.unwrap() > 11 * 3600);
    assert_ne!(status.expires, status.attributes_expire);
}

/// Attributes that end a moment before the proxy, as voms-proxy-init writes them (a second
/// earlier), add no warning: only an hour or more is worth one.
#[test]
fn attributes_that_end_a_moment_before_the_proxy_are_not_warned_about() {
    let until = seconds(12) - 2;
    let status = status("moment", Some(voms(&[b"/cms"], seconds(-1), until)));
    assert_eq!(status.state, "valid");
    assert_eq!(status.attributes_expire, Some(written(until)));
    assert_eq!(status.warning, None);
}

/// Attributes that have ended leave the proxy valid, since some storage accepts it by its
/// owner alone, and the warning says what ended and what to do.
#[test]
fn attributes_that_have_ended_are_warned_of_and_the_proxy_stays_valid() {
    let until = seconds(-1);
    let status = status("ended", Some(voms(&[b"/cms"], seconds(-5), until)));
    assert_eq!(status.state, "valid");
    assert!(status.usable());
    let warning = status.warning.unwrap();
    assert!(warning.contains("VOMS attributes for cms expired at"));
    assert!(warning.contains(&written(until)));
    assert!(status.renew, "a new proxy brings new attributes");
    assert!(status.seconds_left.unwrap() > 11 * 3600);
}

/// A proxy without the extension, with one that is not an attribute certificate, or with one
/// that is cut off, is valid and says nothing of an experiment.
#[test]
fn a_proxy_without_readable_attributes_is_still_valid() {
    let whole = voms(&[b"/cms"], seconds(-1), seconds(24));
    let cut = whole[..whole.len() - 9].to_vec();
    let cases = [
        ("plain", None),
        ("words", Some(b"not an attribute certificate".to_vec())),
        ("cut", Some(cut)),
        ("empty", Some(Vec::new())),
    ];
    for (name, extension) in cases {
        let status = status(name, extension);
        assert_eq!(status.state, "valid", "{name}");
        assert_eq!(status.organisation, None, "{name}");
        assert_eq!(status.attributes_expire, None, "{name}");
        assert_eq!(status.warning, None, "{name}");
    }
}

/// An organisation written with anything but the characters organisations use is not shown.
#[test]
fn an_organisation_with_odd_characters_is_refused() {
    let odd: [&[u8]; 5] = [
        b"/c\x1b[31mms/Role=NULL",
        b"/cms atlas/Role=NULL",
        b"/<b>cms</b>",
        b"cms",
        b"/cms\n/Role=NULL",
    ];
    for (at, name) in odd.into_iter().enumerate() {
        let contents = voms(&[name, b"/cms"], seconds(-1), seconds(24));
        let status = status(&format!("odd{at}"), Some(contents));
        assert_eq!(status.state, "valid", "{name:?}");
        assert_eq!(status.organisation, None, "{name:?}");
        assert_eq!(status.attributes_expire, None, "{name:?}");
    }
}
