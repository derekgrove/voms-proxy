//! Find the grid proxy a user has on this machine and say what state it is in, or make one
//! from the user's certificate (`user`, `make`).
//!
//! Lifted from ReNorm `engine/src/proxy.rs` and `proxy/der.rs` at commit c0aa60b (sagitta carried
//! a verbatim copy of `der.rs`); `utc` was inlined from ReNorm `press.rs`.
//!
//! The search follows what `voms-proxy-init` and similar tools do: a path the program was
//! given, then the `X509_USER_PROXY` variable, then `/tmp/x509up_u<user id>`. Nothing of XRootD,
//! Globus, or VOMS was read into this code or copied; the order and the file's layout are from
//! their documentation and from RFC 3820.
//! Documentation: <https://www.rfc-editor.org/rfc/rfc3820>;
//! <https://italiangrid.github.io/voms/documentation/voms-clients-guide/3.0.3/>;
//! <https://www.ogf.org/documents/GFD.182.pdf>
//! The VOMS attributes inside the proxy are read too: which experiment (virtual organisation)
//! they are for, and when they end, which can be before the proxy does.
//! Limits: the attributes are read as the proxy states them and their signature is not
//! checked, since a storage decides for itself; there is no usual place on Windows.

pub mod der;
pub mod make;
pub mod pem;
pub mod server;
pub mod user;

use rustls::pki_types::CertificateDer;
use serde::Serialize;
use std::path::Path;

/// Where the grid credentials are: each a chosen path, or one found the way grid tools look.
#[derive(Clone, Debug, Default)]
pub struct Credentials {
    /// The proxy file: the proxy certificate, its key, and the certificates above it.
    pub proxy: Option<String>,
    /// Which rule found the proxy: `settings`, `environment`, or `usual`.
    pub rule: Option<&'static str>,
    /// The places that were looked in and held no proxy.
    pub tried: Vec<String>,
    /// A folder of extra certificate authorities to trust, as `X509_CERT_DIR` names it.
    pub authorities: Option<String>,
    /// The experiment the program chose, in lower case; the proxy's own when none is chosen.
    pub experiment: Option<String>,
}

/// What a machine offers when credentials are looked for.
#[derive(Clone, Debug, Default)]
pub struct Places {
    /// The value of `X509_USER_PROXY`.
    pub proxy_variable: Option<String>,
    /// The per-user file grid tools write by default.
    pub usual_proxy: Option<String>,
    /// The value of `X509_CERT_DIR`.
    pub authorities_variable: Option<String>,
    /// The folder grid tools read by default.
    pub usual_authorities: Option<String>,
}

/// The numeric id of the user this process runs as, which is what grid tools name the file by.
#[cfg(unix)]
fn user() -> Option<u32> {
    // SAFETY: geteuid takes no argument, touches no memory, and cannot fail.
    Some(unsafe { libc::geteuid() })
}

/// The numeric id of the user; grid proxies have no usual place on this platform.
#[cfg(not(unix))]
fn user() -> Option<u32> {
    None
}

impl Places {
    /// Read what this machine and this process's environment offer.
    pub fn here() -> Self {
        Self {
            proxy_variable: std::env::var("X509_USER_PROXY").ok(),
            usual_proxy: user().map(|user| format!("/tmp/x509up_u{user}")),
            authorities_variable: std::env::var("X509_CERT_DIR").ok(),
            usual_authorities: Some("/etc/grid-security/certificates".into()),
        }
    }
}

impl Credentials {
    /// Take the paths the program chose, or else what this machine offers.
    pub fn chosen(proxy: Option<String>, authorities: Option<String>) -> Self {
        Self::found(proxy, authorities, &Places::here())
    }

    /// Name the experiment whose grid storage the proxy is presented to.
    pub fn for_experiment(mut self, experiment: Option<String>) -> Self {
        let named = experiment.map(|name| name.trim().to_lowercase());
        self.experiment = named.filter(|name| !name.is_empty());
        self
    }

    /// Choose each path by rule: the program's choice (`settings`) first, then the variable, then the usual place when
    /// something is there. A path that was named is kept even when nothing is there, so that
    /// its absence is reported instead of another file being used without a word.
    pub fn found(proxy: Option<String>, authorities: Option<String>, places: &Places) -> Self {
        let given = |path: &Option<String>| {
            let trimmed = path.as_deref().map(str::trim);
            trimmed.filter(|path| !path.is_empty()).map(str::to_owned)
        };
        let there = |path: &Option<String>| given(path).filter(|path| Path::new(path).exists());
        let mut tried = Vec::new();
        let (proxy, rule) = if let Some(path) = given(&proxy) {
            (Some(path), Some("settings"))
        } else if let Some(path) = given(&places.proxy_variable) {
            (Some(path), Some("environment"))
        } else {
            tried.push("X509_USER_PROXY (not set)".to_owned());
            let usual = there(&places.usual_proxy);
            if usual.is_none() {
                tried.extend(given(&places.usual_proxy));
            }
            let rule = usual.is_some().then_some("usual");
            (usual, rule)
        };
        Self {
            proxy,
            rule,
            tried,
            experiment: None,
            authorities: given(&authorities)
                .or(given(&places.authorities_variable))
                .or(there(&places.usual_authorities)),
        }
    }
}

/// The state of the grid proxy, for the user and for deciding whether to present it.
#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    /// `none`, `missing`, `unreadable`, `unsafe`, `noCertificate`, `noKey`, `notYetValid`,
    /// `expired`, or `valid`.
    pub state: &'static str,
    pub path: Option<String>,
    /// Which rule found it: `settings`, `environment`, or `usual`.
    pub rule: Option<&'static str>,
    /// The places looked in that held none.
    pub tried: Vec<String>,
    /// Whose proxy it is: the subject of the certificate the proxy was made from.
    pub identity: Option<String>,
    /// When it stops being valid, as UTC text.
    pub expires: Option<String>,
    pub seconds_left: Option<i64>,
    /// The experiment (virtual organisation) the proxy's VOMS attributes are for.
    pub organisation: Option<String>,
    /// When the VOMS attributes stop being valid, as UTC text.
    pub attributes_expire: Option<String>,
    /// Seconds until then.
    pub attributes_left: Option<i64>,
    /// Something that works but that other grid tools would refuse.
    pub warning: Option<String>,
    /// One sentence saying what the state means.
    pub message: String,
    /// Whether a new proxy is what it needs: there is none, it expired, or its VOMS attributes
    /// did. The program says how to make one.
    pub renew: bool,
}

impl Status {
    /// Whether the proxy can be presented to a storage.
    pub fn usable(&self) -> bool {
        self.state == "valid"
    }
}

/// A proxy that can be presented: its certificates in the file's order, and its key. It is
/// `grid-trust`'s type, so a loaded proxy goes straight to [`grid_trust::client_config`].
pub use grid_trust::Loaded;

/// Overwrite bytes that held a secret, in a way the compiler does not remove.
pub fn wipe(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        // SAFETY: byte is a valid, aligned and exclusive reference to one u8.
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Seconds since 1970 as UTC text to the second.
pub fn utc(seconds: i64) -> String {
    let seconds = seconds.max(0) as u64;
    let (days, rest) = (seconds / 86400, seconds % 86400);
    let shifted = days as i64 + 719468;
    let era = shifted.div_euclid(146097);
    let day = shifted.rem_euclid(146097);
    let year = (day - day / 1460 + day / 36524 - day / 146096) / 365;
    let within = day - (365 * year + year / 4 - year / 100);
    let month = (5 * within + 2) / 153;
    let date = within - (153 * month + 2) / 5 + 1;
    let (month, year) = if month < 10 {
        (month + 3, year + era * 400)
    } else {
        (month - 9, year + era * 400 + 1)
    };
    let (hour, minute, second) = (rest / 3600, rest % 3600 / 60, rest % 60);
    format!("{year:04}-{month:02}-{date:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// A length of time in the largest unit that fits.
fn span(seconds: i64) -> String {
    let (amount, unit) = match seconds {
        86400.. => (seconds / 86400, "day"),
        3600.. => (seconds / 3600, "hour"),
        _ => (seconds.max(60) / 60, "minute"),
    };
    format!("{amount} {unit}{}", if amount == 1 { "" } else { "s" })
}

/// Say why a file is not taken as the user's proxy, or what about it other tools would refuse.
/// A file another account owns is never used, however it was named: a shared folder lets
/// anyone put a file where a variable points. The usual place must also hold the file itself.
#[cfg(unix)]
fn unsafe_file(path: &str, usual: bool) -> (Option<String>, Option<String>) {
    use std::os::unix::fs::MetadataExt;
    let Ok(held) = std::fs::symlink_metadata(path) else {
        return (None, None);
    };
    let read = std::fs::metadata(path).ok();
    let owner = read.as_ref().map_or(held.uid(), |read| read.uid());
    let other = user().is_some_and(|user| user != owner || user != held.uid());
    if other || (usual && !held.is_file()) {
        let why = "it is not an ordinary file owned by you";
        return (Some(why.into()), None);
    }
    let open = read.is_some_and(|read| read.mode() & 0o077 != 0);
    let warning = "Other accounts on this machine can read this proxy; grid tools want it private";
    (None, open.then(|| warning.into()))
}

/// Ownership is not examined on this platform.
#[cfg(not(unix))]
fn unsafe_file(_: &str, _: bool) -> (Option<String>, Option<String>) {
    (None, None)
}

/// The largest file read as a proxy, in bytes.
const LIMIT: u64 = 1 << 20;

/// Read a proxy file's certificates and key, or say which of them it lacks: the state name
/// (`unreadable`, `noCertificate`, `noKey`) and what the file does.
pub fn load(path: &str) -> Result<Loaded, (&'static str, String)> {
    use std::io::Read;
    let unreadable = |what: String| ("unreadable", what);
    if !std::fs::metadata(path).is_ok_and(|held| held.is_file()) {
        return Err(unreadable("is not an ordinary file".into()));
    }
    let mut bytes = Vec::new();
    let read = std::fs::File::open(path)
        .and_then(|file| file.take(LIMIT + 1).read_to_end(&mut bytes))
        .map_err(|error| unreadable(format!("could not be read ({})", error.kind())))?;
    if read as u64 > LIMIT {
        return Err(unreadable("is too large to be a proxy".into()));
    }
    let chain: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut bytes.as_slice())
        .filter_map(|found| found.ok())
        .collect();
    if chain.is_empty() {
        return Err(("noCertificate", "holds no certificate".into()));
    }
    let key = rustls_pemfile::private_key(&mut bytes.as_slice())
        .ok()
        .flatten();
    let key = key.ok_or(("noKey", "holds no private key".to_owned()))?;
    let ring = rustls::crypto::ring::default_provider();
    if ring.key_provider.load_private_key(key.clone_key()).is_err() {
        let what =
            "holds a private key of a kind that cannot be used (an RSA key needs 2048 bits or more)";
        return Err(("noKey", what.into()));
    }
    Ok(Loaded { chain, key })
}

/// Name whose proxy a chain is: the first certificate that is not itself a proxy, when every
/// certificate before it was issued by the one after.
fn identity(chain: &[der::Certificate]) -> Option<String> {
    let linked = chain
        .windows(2)
        .all(|pair| pair[0].issuer == pair[1].subject);
    let owner = chain.iter().find(|certificate| !certificate.proxy)?;
    linked.then(|| owner.subject.clone())
}

/// Describe the proxy the credentials name, at a given time, and load it when it can be used.
pub fn examine(credentials: &Credentials, now: i64) -> (Status, Option<Loaded>) {
    let mut status = Status {
        path: credentials.proxy.clone(),
        rule: credentials.rule,
        tried: credentials.tried.clone(),
        ..Status::default()
    };
    let Some(path) = credentials.proxy.as_deref() else {
        status.state = "none";
        status.message = "No grid proxy was found".into();
        status.renew = true;
        return (status, None);
    };
    let fail = |mut status: Status, state: &'static str, what: String| {
        status.state = state;
        status.message = format!("The grid proxy at {path} {what}");
        (status, None)
    };
    match std::fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            status.renew = true;
            return fail(status, "missing", "does not exist".into());
        }
        Err(error) => {
            let what = format!("could not be reached ({})", error.kind());
            return fail(status, "unreadable", what);
        }
    }
    let (refused, warning) = unsafe_file(path, credentials.rule == Some("usual"));
    if let Some(why) = refused {
        return fail(status, "unsafe", format!("is not used: {why}"));
    }
    let loaded = match load(path) {
        Ok(loaded) => loaded,
        Err((state, what)) => return fail(status, state, what),
    };
    // The proxy's own certificate must be understood; one above it that is not only leaves
    // the identity unsaid.
    let read: Vec<der::Certificate> = loaded
        .chain
        .iter()
        .map_while(|held| der::read(held))
        .collect();
    if read.is_empty() {
        let what = "holds a certificate that could not be read";
        return fail(status, "noCertificate", what.into());
    }
    let whole = read.len() == loaded.chain.len();
    let begins = read.iter().map(|held| held.not_before).max().unwrap_or(0);
    let ends = read.iter().map(|held| held.not_after).min().unwrap_or(0);
    status.identity = whole.then(|| identity(&read)).flatten();
    status.expires = Some(utc(ends));
    status.seconds_left = Some(ends - now);
    status.warning = warning;
    // The attributes of the newest proxy that has any are the ones a storage evaluates.
    let attributes = read.iter().find_map(|held| held.attributes.as_ref());
    status.organisation = attributes.map(|held| held.organisation.clone());
    status.attributes_expire = attributes.map(|held| utc(held.not_after));
    status.attributes_left = attributes.map(|held| held.not_after - now);
    if now >= ends {
        status.renew = true;
        return fail(status, "expired", format!("expired at {}", utc(ends)));
    }
    if now < begins {
        let what = format!(
            "is not valid until {}; check this machine's clock",
            utc(begins)
        );
        return fail(status, "notYetValid", what);
    }
    if let Some(held) = attributes {
        let until = utc(held.not_after);
        // Left to the storage: some accept a proxy by its owner alone.
        let ended = (now >= held.not_after).then(|| {
            format!(
                "The proxy's VOMS attributes for {} expired at {until}; storage that asks for \
                 them will refuse it",
                held.organisation
            )
        });
        let early = (now < held.not_before).then(|| {
            let from = utc(held.not_before);
            format!("The proxy's VOMS attributes are not valid until {from}")
        });
        let short = (now < held.not_after && held.not_after < ends).then(|| {
            format!("The proxy's VOMS attributes end at {until}, before the proxy itself does")
        });
        status.renew = ended.is_some();
        let said = [status.warning.take(), ended, early, short];
        let said: Vec<String> = said.into_iter().flatten().collect();
        status.warning = (!said.is_empty()).then(|| said.join(". "));
    }
    status.state = "valid";
    status.message = format!("The grid proxy at {path} is valid for {}", span(ends - now));
    (status, Some(loaded))
}

/// The time now, in seconds since 1970.
pub fn now() -> i64 {
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    since.map_or(0, |since| since.as_secs() as i64)
}

/// Describe the proxy the credentials name as it stands now; nothing is contacted.
pub fn status(credentials: &Credentials) -> Status {
    examine(credentials, now()).0
}

/// The experiment (virtual organisation) the usable proxy is for: none when there is no proxy
/// that can be presented, or when it carries no VOMS attributes.
pub fn organisation(credentials: &Credentials) -> Option<String> {
    let status = status(credentials);
    status.usable().then_some(status.organisation).flatten()
}

/// The README's examples, compiled and run as tests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
pub struct ReadmeDoctests;
