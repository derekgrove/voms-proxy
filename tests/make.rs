//! Integration tests for end-entity credential loading (PEM and PKCS #12) and RFC 3820 proxy
//! generation, signing verification, and atomic persistence.
//!
//! All test keys, certificates, and OpenSSL-encrypted fixtures are generated ephemerally at
//! runtime; no real credentials are committed to the repository.

use rcgen::{CertificateParams, DnType, IsCa, Issuer, KeyPair};
use rsa::pkcs8::EncodePrivateKey;
use std::path::{Path, PathBuf};
use std::process::Command;
use voms_proxy::user::{Source, User};
use voms_proxy::{der, make, Credentials, Places};

/// A folder of this test's own that is removed when the test ends.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let folder =
            std::env::temp_dir().join(format!("voms-proxy-make-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        Self(folder)
    }

    /// Write a file only its owner can read and return its path.
    fn private(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A certificate authority and a user it certified: the user's certificate and plain key as PEM.
fn user() -> (String, String) {
    let authority_key = KeyPair::generate().unwrap();
    let mut authority = CertificateParams::new(Vec::<String>::new()).unwrap();
    authority
        .distinguished_name
        .push(DnType::CommonName, "Test Authority");
    authority.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let issuer = Issuer::new(authority, authority_key);
    let rsa = rsa::RsaPrivateKey::new(&mut rand_core::OsRng, 2048).unwrap();
    let key = voms_proxy::pem::block("PRIVATE KEY", rsa.to_pkcs8_der().unwrap().as_bytes());
    let pair = KeyPair::from_pem(&key).unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params
        .distinguished_name
        .push(DnType::CommonName, "Someone Testing");
    let certificate = params.signed_by(&pair, &issuer).unwrap();
    (certificate.pem(), key)
}

/// An attribute certificate in the VOMS layout, for `cms`, valid for the next day.
fn attributes() -> Vec<u8> {
    let wrap = |tag: u8, contents: &[u8]| {
        let mut out = vec![tag];
        match contents.len() {
            short @ 0..=0x7f => out.push(short as u8),
            long => out.extend([0x82, (long >> 8) as u8, long as u8]),
        }
        out.extend(contents);
        out
    };
    let name = [0x2b, 0x06, 0x01, 0x04, 0x01, 0xbe, 0x45, 0x64, 0x64, 0x04];
    let authority = wrap(0xa0, &wrap(0x86, b"test://voms.invalid:15000"));
    let names = wrap(0x30, &wrap(0x04, b"/cms/Role=NULL/Capability=NULL"));
    let syntax = wrap(0x30, &[authority, names].concat());
    let attribute = [wrap(0x06, &name), wrap(0x31, &syntax)].concat();
    let (from, until) = (b"20200101000000Z", b"20991231000000Z");
    let info = [
        wrap(0x02, &[1]),
        wrap(0x30, &wrap(0xa0, &[])),
        wrap(0xa0, &wrap(0x30, &[])),
        wrap(0x30, &[]),
        wrap(0x02, &[7]),
        wrap(0x30, &[wrap(0x18, from), wrap(0x18, until)].concat()),
        wrap(0x30, &wrap(0x30, &attribute)),
        wrap(0x30, &[]),
    ]
    .concat();
    wrap(
        0x30,
        &[wrap(0x30, &info), wrap(0x30, &[]), wrap(0x03, &[0])].concat(),
    )
}

/// Make a proxy from what was read, write it, and check what a status and a verifier say of it.
fn proxy_works(user: &User, scratch: &Scratch) {
    let now = voms_proxy::now();
    let made = make::proxy(user, Some(&attributes()), now, 12 * 3600).unwrap();
    let path = scratch.0.join("x509up_test");
    make::write(&path, &made.text).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let credentials = Credentials::found(
        Some(path.to_string_lossy().into()),
        None,
        &Places::default(),
    );
    let (status, loaded) = voms_proxy::examine(&credentials, now);
    assert_eq!(status.state, "valid", "{}", status.message);
    assert_eq!(status.identity.as_deref(), Some("/CN=Someone Testing"));
    assert_eq!(status.organisation.as_deref(), Some("cms"));
    let seconds = status.seconds_left.unwrap();
    assert!((12 * 3600 - 5..=12 * 3600).contains(&seconds), "{seconds}");
    let chain = loaded.unwrap().chain;
    assert_eq!(chain.len(), 2);
    let proxy = der::read(&chain[0]).unwrap();
    assert!(proxy.proxy);
    let number = proxy
        .subject
        .strip_prefix("/CN=Someone Testing/CN=")
        .unwrap();
    assert!(number.parse::<u32>().is_ok(), "{}", proxy.subject);
    assert_eq!(proxy.issuer, "/CN=Someone Testing");
    assert_eq!(chain[1].as_ref(), user.certificate.as_slice());
    signed_by(&chain[0], &chain[1]);
}

/// Check that a certificate's signature is the user's, with the hash rcgen signs RSA with.
fn signed_by(certificate: &[u8], user: &[u8]) {
    let item = |bytes: &[u8]| -> (usize, usize) {
        let first = bytes[1] as usize;
        match first < 0x80 {
            true => (2, first),
            false => {
                let count = first & 0x7f;
                (
                    2 + count,
                    bytes[2..2 + count]
                        .iter()
                        .fold(0, |n, d| n << 8 | *d as usize),
                )
            }
        }
    };
    let (head, _) = item(certificate);
    let body = &certificate[head..];
    let (fields_head, fields_length) = item(body);
    let fields = &body[..fields_head + fields_length];
    let rest = &body[fields.len()..];
    let (algorithm_head, algorithm_length) = item(rest);
    let signature = &rest[algorithm_head + algorithm_length..];
    let (bits_head, _) = item(signature);
    let signature = &signature[bits_head + 1..];
    let parts = rustls::pki_types::CertificateDer::from(user.to_vec());
    let public = webpki_public(&parts);
    let verifier = ring::signature::UnparsedPublicKey::new(
        &ring::signature::RSA_PKCS1_2048_8192_SHA256,
        public,
    );
    verifier
        .verify(fields, signature)
        .expect("the user's key signed the proxy");
}

/// The RSAPublicKey inside a certificate: the bit string after the subject public key's algorithm.
fn webpki_public(certificate: &[u8]) -> Vec<u8> {
    // The modulus and exponent follow the rsaEncryption identifier and its NULL.
    let marker = [
        0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
    ];
    let at = certificate
        .windows(marker.len())
        .position(|w| w == marker)
        .unwrap()
        + marker.len();
    let bits = &certificate[at..];
    let length = match bits[1] {
        short @ 0..=0x7f => short as usize,
        0x81 => bits[2] as usize,
        _ => (bits[2] as usize) << 8 | bits[3] as usize,
    };
    let head = if bits[1] < 0x80 {
        2
    } else {
        2 + (bits[1] & 0x7f) as usize
    };
    bits[head + 1..head + length].to_vec()
}

/// The `openssl` command, when this machine has one.
fn openssl() -> Option<&'static str> {
    let found = Command::new("openssl")
        .arg("version")
        .output()
        .is_ok_and(|out| out.status.success());
    if !found {
        eprintln!("no openssl command: the files OpenSSL encrypts are not tried");
    }
    found.then_some("openssl")
}

/// Run openssl with these words, failing the test when it fails.
fn run(openssl: &str, words: &[&str]) {
    let out = Command::new(openssl).args(words).output().unwrap();
    assert!(
        out.status.success(),
        "openssl {words:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn a_plain_pem_pair_makes_a_proxy_a_status_reads_as_valid() {
    let scratch = Scratch::new("plain");
    let (certificate, key) = user();
    let source = Source::Pem {
        certificate: scratch.private("usercert.pem", certificate.as_bytes()),
        key: scratch.private("userkey.pem", key.as_bytes()),
    };
    source.private().unwrap();
    assert!(!source.encrypted().unwrap());
    proxy_works(&source.read("").unwrap(), &scratch);
}

#[test]
fn keys_and_p12_files_encrypted_by_openssl_are_read_with_their_passphrase() {
    let Some(openssl) = openssl() else { return };
    let scratch = Scratch::new("openssl");
    let (certificate, key) = user();
    let certificate = scratch.private("usercert.pem", certificate.as_bytes());
    let plain = scratch.private("plain.pem", key.as_bytes());
    let at = |name: &str| scratch.0.join(name).to_string_lossy().into_owned();
    let (plain, cert) = (
        plain.to_string_lossy().into_owned(),
        certificate.to_string_lossy().into_owned(),
    );
    for cipher in ["des3", "aes-256-cbc"] {
        let out = at(&format!("key-{cipher}.pem"));
        run(
            openssl,
            &[
                "pkcs8",
                "-topk8",
                "-v2",
                cipher,
                "-in",
                &plain,
                "-out",
                &out,
                "-passout",
                "pass:pässword",
            ],
        );
        let source = Source::Pem {
            certificate: certificate.clone(),
            key: out.into(),
        };
        assert!(source.encrypted().unwrap());
        let wrong = source.read("password").err().unwrap();
        assert!(wrong.contains("the passphrase is wrong"), "{wrong}");
        proxy_works(&source.read("pässword").unwrap(), &scratch);
    }
    // As CERN's authority writes them (the certificate unencrypted) and as OpenSSL does by
    // default (both encrypted, with 3DES or with AES).
    for (name, encryption) in [
        (
            "cern.p12",
            &["-certpbe", "NONE", "-keypbe", "PBE-SHA1-3DES"][..],
        ),
        (
            "3des.p12",
            &["-certpbe", "PBE-SHA1-3DES", "-keypbe", "PBE-SHA1-3DES"][..],
        ),
        (
            "2des.p12",
            &["-certpbe", "NONE", "-keypbe", "PBE-SHA1-2DES"][..],
        ),
        (
            "aes.p12",
            &["-certpbe", "AES-256-CBC", "-keypbe", "AES-256-CBC"][..],
        ),
    ] {
        let out = at(name);
        let mut words = vec![
            "pkcs12",
            "-export",
            "-in",
            &cert,
            "-inkey",
            &plain,
            "-out",
            &out,
            "-passout",
            "pass:secret",
        ];
        words.extend(encryption);
        let made = Command::new(openssl).args(&words).output().unwrap();
        if !made.status.success() {
            eprintln!(
                "this openssl cannot write {name}: {}",
                String::from_utf8_lossy(&made.stderr)
            );
            continue;
        }
        let source = Source::P12(out.into());
        let wrong = source.read("Secret").err().unwrap();
        assert!(wrong.contains("passphrase is wrong"), "{name}: {wrong}");
        proxy_works(&source.read("secret").unwrap(), &scratch);
    }
}

#[test]
fn a_p12_encrypted_with_rc2_is_refused_with_the_commands_that_split_it() {
    let Some(openssl) = openssl() else { return };
    let scratch = Scratch::new("rc2");
    let (certificate, key) = user();
    let cert = scratch.private("usercert.pem", certificate.as_bytes());
    let plain = scratch.private("plain.pem", key.as_bytes());
    let out = scratch.0.join("rc2.p12");
    let words = [
        "pkcs12",
        "-export",
        "-in",
        cert.to_str().unwrap(),
        "-inkey",
        plain.to_str().unwrap(),
        "-out",
        out.to_str().unwrap(),
        "-passout",
        "pass:secret",
        "-certpbe",
        "PBE-SHA1-RC2-40",
        "-keypbe",
        "PBE-SHA1-3DES",
    ];
    let made = Command::new(openssl).args(words).output().unwrap();
    if !made.status.success() {
        eprintln!(
            "this openssl cannot write RC2: {}",
            String::from_utf8_lossy(&made.stderr)
        );
        return;
    }
    let said = Source::P12(out).read("secret").err().unwrap();
    assert!(
        said.contains("RC2") && said.contains("-clcerts") && said.contains("-legacy"),
        "{said}"
    );
}

#[test]
fn the_proxy_uses_its_key_for_no_more_than_the_user_may() {
    let scratch = Scratch::new("uses");
    let authority_key = KeyPair::generate().unwrap();
    let mut authority = CertificateParams::new(Vec::<String>::new()).unwrap();
    authority.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let issuer = Issuer::new(authority, authority_key);
    let rsa = rsa::RsaPrivateKey::new(&mut rand_core::OsRng, 2048).unwrap();
    let key = voms_proxy::pem::block("PRIVATE KEY", rsa.to_pkcs8_der().unwrap().as_bytes());
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params
        .distinguished_name
        .push(DnType::CommonName, "Signing Only");
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::DigitalSignature,
        rcgen::KeyUsagePurpose::KeyCertSign,
    ];
    let certificate = params
        .signed_by(&KeyPair::from_pem(&key).unwrap(), &issuer)
        .unwrap();
    let source = Source::Pem {
        certificate: scratch.private("usercert.pem", certificate.pem().as_bytes()),
        key: scratch.private("userkey.pem", key.as_bytes()),
    };
    let made = make::proxy(&source.read("").unwrap(), None, voms_proxy::now(), 3600).unwrap();
    assert_eq!(
        made.text.len(),
        made.text.capacity(),
        "proxy PEM buffer should not reallocate"
    );
    assert!(!format!("{made:?}").contains("BEGIN RSA PRIVATE KEY"));
    let proxy = voms_proxy::pem::blocks(&made.text).remove(0);
    // Key usage, critical, digital signature alone: 7 unused bits of 0x80.
    let wanted = [
        0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x07, 0x80,
    ];
    assert!(proxy.der.windows(wanted.len()).any(|w| w == wanted));
    assert!(make::proxy(&source.read("").unwrap(), None, voms_proxy::now(), 0).is_err());
    assert!(make::proxy(&source.read("").unwrap(), Some(b"not-der"), voms_proxy::now(), 3600).is_err());
}

#[test]
fn proxy_security_checks_reject_open_permissions_mismatched_key_and_broken_chain() {
    let scratch = Scratch::new("security");
    let (cert_a, key_a) = user();
    let (_, key_b) = user();
    let src_a = Source::Pem {
        certificate: scratch.private("a.pem", cert_a.as_bytes()),
        key: scratch.private("a.key", key_a.as_bytes()),
    };
    let user_a = src_a.read("").unwrap();
    assert!(!format!("{user_a:?}").contains("key: ["));
    let now = voms_proxy::now();
    let made = make::proxy(&user_a, Some(&attributes()), now, 3600).unwrap();

    // 1. World-readable (0o644) and world-writable (0o666) proxy files are rejected as unsafe.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for mode in [0o644, 0o666] {
            let p = scratch.0.join(format!("open_{mode:o}"));
            make::write(&p, &made.text).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
            let creds = Credentials::found(Some(p.to_string_lossy().into()), None, &Places::default());
            let (st, loaded) = voms_proxy::examine(&creds, now);
            assert_eq!(st.state, "unsafe", "mode {mode:o}: {}", st.message);
            assert!(loaded.is_none());
        }
        // Symlink at the default ("usual") path is refused.
        let real = scratch.0.join("real_proxy");
        make::write(&real, &made.text).unwrap();
        let link = scratch.0.join("x509up_link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let places = Places {
            usual_proxy: Some(link.to_string_lossy().into()),
            ..Places::default()
        };
        let creds = Credentials::found(None, None, &places);
        let (st, loaded) = voms_proxy::examine(&creds, now);
        assert_eq!(st.state, "unsafe", "{}", st.message);
        assert!(loaded.is_none());
    }

    // 2. Mismatched private key in proxy file is rejected as noKey.
    let blocks = voms_proxy::pem::blocks(&made.text);
    let mismatched = format!(
        "{}{}{}",
        voms_proxy::pem::block("CERTIFICATE", &blocks[0].der),
        key_b,
        voms_proxy::pem::block("CERTIFICATE", &blocks[2].der),
    );
    let mismatch_path = scratch.private("mismatch", mismatched.as_bytes());
    let creds = Credentials::found(
        Some(mismatch_path.to_string_lossy().into()),
        None,
        &Places::default(),
    );
    let (st, loaded) = voms_proxy::examine(&creds, now);
    assert_eq!(st.state, "noKey", "{}", st.message);
    assert!(loaded.is_none());

    // 3. Broken certificate chain (unrelated issuer subject) is rejected as noCertificate.
    let other_authority_key = KeyPair::generate().unwrap();
    let mut other_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    other_params
        .distinguished_name
        .push(DnType::CommonName, "Someone Else");
    let other_cert = other_params.self_signed(&other_authority_key).unwrap();
    let broken_chain = format!(
        "{}{}{}",
        voms_proxy::pem::block("CERTIFICATE", &blocks[0].der),
        voms_proxy::pem::block("RSA PRIVATE KEY", &blocks[1].der),
        other_cert.pem(),
    );
    let broken_path = scratch.private("broken_chain", broken_chain.as_bytes());
    let creds = Credentials::found(
        Some(broken_path.to_string_lossy().into()),
        None,
        &Places::default(),
    );
    let (st, loaded) = voms_proxy::examine(&creds, now);
    assert_eq!(st.state, "noCertificate", "{}", st.message);
    assert!(loaded.is_none());

    // 4. Experiment mismatch emits a warning and sets renew = true.
    let good = scratch.0.join("good_proxy");
    make::write(&good, &made.text).unwrap();
    let creds = Credentials::found(Some(good.to_string_lossy().into()), None, &Places::default())
        .for_experiment(Some("atlas".into()));
    let (st, loaded) = voms_proxy::examine(&creds, now);
    assert_eq!(st.state, "valid");
    assert!(loaded.is_some());
    assert!(st.renew);
    assert!(st
        .warning
        .as_deref()
        .is_some_and(|w| w.contains("for cms, not atlas")));

    // Matching experiment produces no warning.
    let creds = creds.for_experiment(Some("cms".into()));
    let (st, _) = voms_proxy::examine(&creds, now);
    assert_eq!(st.state, "valid");
    assert_eq!(st.warning, None);
    assert!(!st.renew);

    // 5. Negative UNIX timestamps format cleanly in utc().
    assert_eq!(voms_proxy::utc(-86400), "1969-12-31T00:00:00Z");
}

#[test]
fn a_key_others_can_read_and_a_key_of_another_certificate_are_refused() {
    let scratch = Scratch::new("refused");
    let (certificate, key) = user();
    let (_, other) = user();
    let source = Source::Pem {
        certificate: scratch.private("usercert.pem", certificate.as_bytes()),
        key: scratch.private("userkey.pem", other.as_bytes()),
    };
    let said = source.read("").err().unwrap();
    assert!(
        said.contains("does not belong to the certificate"),
        "{said}"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let open = scratch.private("open.pem", key.as_bytes());
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o644)).unwrap();
        let source = Source::Pem {
            certificate: scratch.0.join("usercert.pem"),
            key: open.clone(),
        };
        let said = source.private().err().unwrap();
        assert!(
            said.contains(&format!("chmod 600 {}", open.display())),
            "{said}"
        );
    }
}

#[test]
fn a_key_encrypted_the_old_openssl_way_is_refused_before_any_passphrase() {
    let scratch = Scratch::new("old");
    let (certificate, _) = user();
    let old = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\
               DEK-Info: DES-EDE3-CBC,0011223344556677\n\nTWFu\n-----END RSA PRIVATE KEY-----\n";
    let source = Source::Pem {
        certificate: scratch.private("usercert.pem", certificate.as_bytes()),
        key: scratch.private("userkey.pem", old.as_bytes()),
    };
    let said = source.encrypted().err().unwrap();
    assert!(
        said.contains("the old OpenSSL way") && said.contains("openssl pkcs8 -topk8"),
        "{said}"
    );
}

#[test]
fn the_certificate_is_found_where_grid_tools_look() {
    let scratch = Scratch::new("find");
    let globus = scratch.0.as_path();
    let none = Source::find(globus, None, None).err().unwrap();
    assert!(none.contains("No grid certificate was found"), "{none}");
    scratch.private("mine.p12", b"");
    assert_eq!(
        Source::find(globus, None, None),
        Ok(Source::P12(globus.join("mine.p12")))
    );
    scratch.private("other.p12", b"");
    assert!(Source::find(globus, None, None)
        .err()
        .unwrap()
        .contains("rename the one to use usercred.p12"));
    scratch.private("usercred.p12", b"");
    assert_eq!(
        Source::find(globus, None, None),
        Ok(Source::P12(globus.join("usercred.p12")))
    );
    scratch.private("usercert.pem", b"");
    scratch.private("userkey.pem", b"");
    let pem = Source::Pem {
        certificate: globus.join("usercert.pem"),
        key: globus.join("userkey.pem"),
    };
    assert_eq!(Source::find(globus, None, None), Ok(pem));
    let named = Source::find(
        globus,
        Some("/elsewhere/c.pem".into()),
        Some("/elsewhere/k.pem".into()),
    );
    let named_pem = Source::Pem {
        certificate: "/elsewhere/c.pem".into(),
        key: "/elsewhere/k.pem".into(),
    };
    assert_eq!(named, Ok(named_pem));
    assert_eq!(
        Source::find(Path::new("/nowhere"), Some("/x/me.p12".into()), None),
        Ok(Source::P12("/x/me.p12".into()))
    );
}
