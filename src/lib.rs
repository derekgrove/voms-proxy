//! Discovery, inspection, and generation of RFC 3820 X.509 grid proxy certificates with VOMS
//! attribute extensions.
//!
//! Proxy file discovery follows standard WLCG and Globus conventions: an explicitly configured
//! path takes precedence, followed by the `X509_USER_PROXY` environment variable, and finally
//! `/tmp/x509up_u<euid>` on Unix systems. Certificate chain parsing, VOMS Attribute Certificate
//! extraction, and proxy construction are implemented directly from published specifications
//! without external Globus, XRootD, or VOMS client libraries:
//!
//! - RFC 3820: <https://www.rfc-editor.org/rfc/rfc3820>
//! - VOMS Clients Guide: <https://italiangrid.github.io/voms/documentation/voms-clients-guide/3.0.3/>
//! - OGF GFD-I.182: <https://www.ogf.org/documents/GFD.182.pdf>
//!
//! # Limitations
//!
//! Embedded VOMS Attribute Certificates are parsed for informational reporting only; their
//! cryptographic signatures are not verified by this crate, as authorization and signature
//! validation are performed by the receiving storage or compute service. On non-Unix targets,
//! no default proxy location or ownership verification is defined.

pub mod der;
pub mod make;
pub mod pem;
pub mod server;
pub mod user;

use serde::Serialize;
use std::path::Path;

/// Resolved paths and discovery metadata for grid X.509 credentials.
#[derive(Clone, Debug, Default)]
pub struct Credentials {
    /// Path to the proxy certificate file (proxy certificate, private key, and issuer chain).
    pub proxy: Option<String>,
    /// Resolution source that selected `proxy`: `"settings"`, `"environment"`, or `"usual"`.
    pub rule: Option<&'static str>,
    /// Candidate locations checked during discovery that did not contain a proxy file.
    pub tried: Vec<String>,
    /// Directory of additional trusted CA certificates (analogous to `X509_CERT_DIR`).
    pub authorities: Option<String>,
    /// Target Virtual Organisation (experiment) identifier in lowercase, if explicitly configured.
    pub experiment: Option<String>,
}

/// Environment and host-default search paths for grid credentials.
#[derive(Clone, Debug, Default)]
pub struct Places {
    /// Value of the `X509_USER_PROXY` environment variable, if set.
    pub proxy_variable: Option<String>,
    /// Default per-user proxy path (typically `/tmp/x509up_u<euid>` on Unix).
    pub usual_proxy: Option<String>,
    /// Value of the `X509_CERT_DIR` environment variable, if set.
    pub authorities_variable: Option<String>,
    /// Default system CA certificate directory (typically `/etc/grid-security/certificates`).
    pub usual_authorities: Option<String>,
}

/// Returns the effective numeric user ID (`geteuid`) of the current process on Unix.
#[cfg(unix)]
fn user() -> Option<u32> {
    // SAFETY: geteuid takes no argument, touches no memory, and cannot fail.
    Some(unsafe { libc::geteuid() })
}

/// Returns `None` on non-Unix targets where no default UID-based proxy path is defined.
#[cfg(not(unix))]
fn user() -> Option<u32> {
    None
}

impl Places {
    /// Populates search paths from the current process environment and platform defaults.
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
    /// Resolves credential paths using explicit overrides first, falling back to [`Places::here`].
    pub fn chosen(proxy: Option<String>, authorities: Option<String>) -> Self {
        Self::found(proxy, authorities, &Places::here())
    }

    /// Associates a normalized lowercase Virtual Organisation (experiment) name with these credentials.
    pub fn for_experiment(mut self, experiment: Option<String>) -> Self {
        let named = experiment.map(|name| name.trim().to_lowercase());
        self.experiment = named.filter(|name| !name.is_empty());
        self
    }

    /// Resolves proxy and CA directory paths according to standard precedence: explicit
    /// configuration (`"settings"`), environment variable (`"environment"`), and finally the
    /// platform default (`"usual"`) if present on disk.
    ///
    /// Explicitly configured or environment-specified paths are preserved even when absent so
    /// subsequent inspection reports a missing file rather than silently falling back.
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

/// Diagnostic summary of a grid proxy certificate and its embedded VOMS attributes.
#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    /// Validation state: `"none"`, `"missing"`, `"unreadable"`, `"unsafe"`, `"noCertificate"`,
    /// `"noKey"`, `"notYetValid"`, `"expired"`, or `"valid"`.
    pub state: &'static str,
    /// Path to the inspected proxy file, if resolved.
    pub path: Option<String>,
    /// Discovery rule that selected `path`: `"settings"`, `"environment"`, or `"usual"`.
    pub rule: Option<&'static str>,
    /// Candidate locations checked that held no proxy file.
    pub tried: Vec<String>,
    /// End-entity Distinguished Name (`/KEY=value...`) of the proxy holder, if the chain links cleanly.
    pub identity: Option<String>,
    /// Earliest `NotAfter` timestamp across the parsed certificate chain, formatted as ISO 8601 UTC.
    pub expires: Option<String>,
    /// Remaining lifetime of the proxy certificate in seconds (negative if expired).
    pub seconds_left: Option<i64>,
    /// Virtual Organisation parsed from the first VOMS Attribute Certificate, if present.
    pub organisation: Option<String>,
    /// Expiration timestamp of the VOMS Attribute Certificate, formatted as ISO 8601 UTC.
    pub attributes_expire: Option<String>,
    /// Remaining lifetime of the VOMS Attribute Certificate in seconds (negative if expired).
    pub attributes_left: Option<i64>,
    /// Non-fatal diagnostics (e.g., overly permissive file mode or shortened/expired VOMS attributes).
    pub warning: Option<String>,
    /// Human-readable summary of the proxy state.
    pub message: String,
    /// Indicates whether generating a new proxy is recommended (missing, expired, or expired VOMS attributes).
    pub renew: bool,
}

impl Status {
    /// Returns `true` if the proxy certificate is valid and can be presented for TLS authentication.
    pub fn usable(&self) -> bool {
        self.state == "valid"
    }
}

/// Loaded X.509 certificate chain and corresponding private key ready for TLS client authentication.
///
/// Re-exported from `grid-trust` so loaded credentials can be passed directly to
/// [`grid_trust::client_config`].
pub use grid_trust::Loaded;

/// Overwrites `bytes` with zeros using `zeroize` so the compiler cannot elide the wipe.
pub fn wipe(bytes: &mut [u8]) {
    zeroize::Zeroize::zeroize(bytes);
}

/// Formats a UNIX timestamp (seconds since 1970-01-01T00:00:00Z) as ISO 8601 UTC text.
pub fn utc(seconds: i64) -> String {
    let (days, rest) = (seconds.div_euclid(86400), seconds.rem_euclid(86400) as u64);
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day = shifted.rem_euclid(146_097);
    let year = (day - day / 1460 + day / 36_524 - day / 146_096) / 365;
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

/// Formats a positive duration in seconds using the coarsest applicable unit (days, hours, or minutes).
fn span(seconds: i64) -> String {
    let (amount, unit) = match seconds {
        86400.. => (seconds / 86400, "day"),
        3600.. => (seconds / 3600, "hour"),
        _ => (seconds.max(60) / 60, "minute"),
    };
    format!("{amount} {unit}{}", if amount == 1 { "" } else { "s" })
}

/// Opens a proxy file once and verifies ownership, file type, and restrictive permissions on Unix.
///
/// Rejects files not owned by the effective UID, symlinks/non-regular files at the default `/tmp`
/// location, files that change identity between `lstat` and `fstat`, and files readable or
/// writable by group or others (`mode & 0o077 != 0`).
#[cfg(unix)]
fn open_checked(path: &str, usual: bool) -> Result<std::fs::File, (&'static str, String)> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let lstat = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(("missing", "does not exist".into()));
        }
        Err(error) => {
            return Err((
                "unreadable",
                format!("could not be reached ({})", error.kind()),
            ));
        }
    };
    if user().is_some_and(|uid| uid != lstat.uid()) || (usual && !lstat.is_file()) {
        return Err((
            "unsafe",
            "is not used: it is not an ordinary file owned by you".into(),
        ));
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    let flags = libc::O_NONBLOCK | if usual { libc::O_NOFOLLOW } else { 0 };
    options.custom_flags(flags);
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.raw_os_error() == Some(libc::ELOOP) => {
            return Err((
                "unsafe",
                "is not used: it is not an ordinary file owned by you".into(),
            ));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(("missing", "does not exist".into()));
        }
        Err(error) => {
            return Err((
                "unreadable",
                format!("could not be read ({})", error.kind()),
            ));
        }
    };
    let fstat = file
        .metadata()
        .map_err(|error| ("unreadable", format!("could not be read ({})", error.kind())))?;
    if !fstat.is_file() {
        return Err(("unreadable", "is not an ordinary file".into()));
    }
    if user().is_some_and(|uid| uid != fstat.uid())
        || (usual && (fstat.dev() != lstat.dev() || fstat.ino() != lstat.ino()))
    {
        return Err((
            "unsafe",
            "is not used: it is not an ordinary file owned by you".into(),
        ));
    }
    if fstat.mode() & 0o077 != 0 {
        return Err((
            "unsafe",
            format!(
                "is not used: other accounts can access this proxy; fix with: chmod 600 {path}"
            ),
        ));
    }
    Ok(file)
}

/// Opens a proxy file on non-Unix targets; Unix ownership and mode checks are not available.
#[cfg(not(unix))]
fn open_checked(path: &str, _usual: bool) -> Result<std::fs::File, (&'static str, String)> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(("missing", "does not exist".into()));
        }
        Err(error) => {
            return Err((
                "unreadable",
                format!("could not be reached ({})", error.kind()),
            ));
        }
    }
    let file = std::fs::File::open(path)
        .map_err(|error| ("unreadable", format!("could not be read ({})", error.kind())))?;
    if !file.metadata().is_ok_and(|meta| meta.is_file()) {
        return Err(("unreadable", "is not an ordinary file".into()));
    }
    Ok(file)
}

/// Maximum proxy or credential file size accepted (1 MiB).
pub(crate) const LIMIT: u64 = 1 << 20;

/// Reads and validates a proxy certificate chain and matching private key from an open file.
fn load_file(file: std::fs::File) -> Result<Loaded, (&'static str, String)> {
    use std::io::Read;
    let unreadable = |what: String| ("unreadable", what);
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    let read = file
        .take(LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| unreadable(format!("could not be read ({})", error.kind())))?;
    if read as u64 > LIMIT {
        return Err(unreadable("is too large to be a proxy".into()));
    }
    let mut chain = Vec::new();
    for entry in rustls_pemfile::certs(&mut bytes.as_slice()) {
        let cert = entry.map_err(|_| {
            (
                "noCertificate",
                "holds a malformed PEM certificate block".into(),
            )
        })?;
        chain.push(cert);
    }
    if chain.is_empty() {
        return Err(("noCertificate", "holds no certificate".into()));
    }
    let key = rustls_pemfile::private_key(&mut bytes.as_slice())
        .map_err(|_| ("noKey", "holds a malformed private key block".to_owned()))?
        .ok_or(("noKey", "holds no private key".to_owned()))?;
    let signing_key = rustls::crypto::ring::sign::any_supported_type(&key).map_err(|_| {
        (
            "noKey",
            "holds a private key of a kind that cannot be used (an RSA key needs 2048 bits or more)"
                .to_owned(),
        )
    })?;
    if let Some(spki) = signing_key.public_key() {
        let matches = der::parts(&chain[0]).is_some_and(|parts| parts.spki == spki.as_ref());
        if !matches {
            return Err((
                "noKey",
                "holds a private key that does not match its proxy certificate".into(),
            ));
        }
    }
    Ok(Loaded { chain, key })
}

/// Loads the PEM-encoded certificate chain and matching private key from `path`, validating that
/// the key is supported by the `ring` cryptographic provider and corresponds to the leaf certificate.
///
/// On failure, returns a pair `(state, description)` where `state` is one of `"unreadable"`,
/// `"noCertificate"`, or `"noKey"`.
pub fn load(path: &str) -> Result<Loaded, (&'static str, String)> {
    let file = std::fs::File::open(path)
        .map_err(|error| ("unreadable", format!("could not be read ({})", error.kind())))?;
    if !file.metadata().is_ok_and(|held| held.is_file()) {
        return Err(("unreadable", "is not an ordinary file".into()));
    }
    load_file(file)
}

/// Extracts the end-entity subject DN from a linked certificate chain, returning `None` if every
/// certificate is itself a proxy.
fn identity(chain: &[der::Certificate]) -> Option<String> {
    chain
        .iter()
        .find(|certificate| !certificate.proxy)
        .map(|owner| owner.subject.clone())
}

/// Evaluates the proxy specified by `credentials` at UNIX timestamp `now`, returning its
/// diagnostic [`Status`] and, when valid, the [`Loaded`] certificate chain and private key.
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
    let file = match open_checked(path, credentials.rule == Some("usual")) {
        Ok(file) => file,
        Err(("missing", what)) => {
            status.renew = true;
            return fail(status, "missing", what);
        }
        Err((state, what)) => return fail(status, state, what),
    };
    let loaded = match load_file(file) {
        Ok(loaded) => loaded,
        Err((state, what)) => return fail(status, state, what),
    };
    let mut read = Vec::with_capacity(loaded.chain.len());
    for held in &loaded.chain {
        let Some(cert) = der::read(held) else {
            let what = "holds a certificate that could not be read";
            return fail(status, "noCertificate", what.into());
        };
        read.push(cert);
    }
    let linked = read
        .windows(2)
        .all(|pair| pair[0].issuer == pair[1].subject);
    if !linked {
        let what = "holds a certificate chain whose issuers do not match";
        return fail(status, "noCertificate", what.into());
    }
    let begins = read.iter().map(|held| held.not_before).max().unwrap_or(0);
    let ends = read.iter().map(|held| held.not_after).min().unwrap_or(0);
    status.identity = identity(&read);
    status.expires = Some(utc(ends));
    status.seconds_left = Some(ends - now);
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
    let mut warnings = Vec::new();
    if let Some(held) = attributes {
        let until = utc(held.not_after);
        // Left to the storage: some accept a proxy by its owner alone.
        if now >= held.not_after {
            warnings.push(format!(
                "The proxy's VOMS attributes for {} expired at {until}; storage that asks for \
                 them will refuse it",
                held.organisation
            ));
            status.renew = true;
        }
        if now < held.not_before {
            let from = utc(held.not_before);
            warnings.push(format!(
                "The proxy's VOMS attributes are not valid until {from}"
            ));
        }
        // voms-proxy-init's attributes end a second before its proxy: only an hour is worth saying.
        if now < held.not_after && held.not_after.saturating_add(3600) <= ends {
            warnings.push(format!(
                "The proxy's VOMS attributes end at {until}, before the proxy itself does"
            ));
        }
    }
    if let Some(expected) = credentials.experiment.as_deref() {
        match status.organisation.as_deref() {
            Some(actual) if actual == expected => {}
            Some(actual) => {
                warnings.push(format!(
                    "The proxy's VOMS attributes are for {actual}, not {expected}"
                ));
                status.renew = true;
            }
            None => {
                warnings.push(format!(
                    "The proxy carries no VOMS attributes for {expected}"
                ));
                status.renew = true;
            }
        }
    }
    status.warning = (!warnings.is_empty()).then(|| warnings.join(". "));
    status.state = "valid";
    status.message = format!("The grid proxy at {path} is valid for {}", span(ends - now));
    (status, Some(loaded))
}

/// Returns the current system time as seconds since the UNIX epoch (0 if before 1970).
pub fn now() -> i64 {
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    since.map_or(0, |since| since.as_secs() as i64)
}

/// Evaluates the proxy referenced by `credentials` at the current system time without performing
/// network I/O.
pub fn status(credentials: &Credentials) -> Status {
    examine(credentials, now()).0
}

/// Returns the Virtual Organisation of a valid proxy's VOMS attributes, or `None` if the proxy
/// is unusable or carries no readable VOMS attributes.
pub fn organisation(credentials: &Credentials) -> Option<String> {
    let status = status(credentials);
    status.usable().then_some(status.organisation).flatten()
}

/// Compiles and tests code examples from `README.md` as rustdoc tests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
pub struct ReadmeDoctests;
