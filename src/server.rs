//! Client for retrieving VOMS Attribute Certificates over HTTPS from an INDIGO IAM VOMS
//! Attribute Authority (VOMS-AA).
//!
//! Queries `GET /generate-ac?fqans=<fqans>&lifetime=<seconds>` using mutually authenticated TLS
//! with the user's end-entity credentials, expecting either `<voms><ac>base64</ac></voms>` or
//! `<voms><error><code>…</code><message>…</message></error></voms>`. Verified against the CMS
//! INDIGO IAM VOMS-AA endpoint on port 443 (2026-10-19).
//!
//! Reference: <https://indigo-iam.github.io/v/current/docs/reference/configuration/voms-aa/>

use crate::Loaded;

/// Built-in mapping from Virtual Organisation names to INDIGO IAM VOMS-AA hostnames.
pub const SERVERS: &[(&str, &str)] = &[
    ("alice", "voms-alice-auth.cern.ch"),
    ("atlas", "voms-atlas-auth.cern.ch"),
    ("cms", "voms-cms-auth.cern.ch"),
    ("lhcb", "voms-lhcb-auth.cern.ch"),
];

/// Extracts the substring enclosed between `<tag ...>` and `</tag>`, if present.
fn between<'a>(text: &'a str, tag: &str) -> Option<&'a str> {
    let prefix = format!("<{tag}");
    let mut offset = 0;
    while let Some(pos) = text[offset..].find(&prefix) {
        let open_start = offset + pos;
        let after_name = open_start + prefix.len();
        let next = text.as_bytes().get(after_name).copied();
        if matches!(next, Some(b'>' | b' ' | b'\t' | b'\r' | b'\n')) {
            let close_angle = text[after_name..].find('>')? + after_name;
            if text.as_bytes().get(close_angle.saturating_sub(1)) == Some(&b'/') {
                offset = close_angle + 1;
                continue;
            }
            let content_start = close_angle + 1;
            let end_tag = format!("</{tag}>");
            let content_end = text[content_start..].find(&end_tag)? + content_start;
            return Some(&text[content_start..content_end]);
        }
        offset = after_name;
    }
    None
}

/// Decodes common XML predefined entities and numeric CR/LF references in server messages.
fn unescape_xml(text: &str) -> String {
    text.replace("&#13;", "\r")
        .replace("&#10;", "\n")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// Parses an XML response from a VOMS-AA `/generate-ac` endpoint, returning the DER-encoded
/// Attribute Certificate on success or the server's error diagnostic on failure.
pub fn read_answer(text: &str) -> Result<Vec<u8>, String> {
    if let Some(ac) = between(text, "ac") {
        let ac = ac.replace("&#13;", "").replace("&#10;", "");
        let ac = crate::pem::decode(&ac).filter(|ac| crate::der::whole(ac));
        return ac.ok_or_else(|| "its attribute certificate could not be read".into());
    }
    let said = between(text, "message").or_else(|| between(text, "code"));
    Err(
        said.map_or("it gave no attribute certificate".into(), |said| {
            format!("it said: {}", unescape_xml(said).trim())
        }),
    )
}

/// Validates a VOMS server authority (`hostname` or `hostname:port`) against URL injection.
fn valid_host(host: &str) -> Result<&str, String> {
    let host = host.trim();
    if host.is_empty() {
        return Err("VOMS server hostname must not be empty".into());
    }
    let (name, port) = match host.rsplit_once(':') {
        Some((name, port)) => (name, Some(port)),
        None => (host, None),
    };
    let name_ok = !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'));
    let port_ok = port.is_none_or(|p| !p.is_empty() && p.parse::<u16>().is_ok_and(|n| n > 0));
    if !name_ok || !port_ok {
        return Err(format!(
            "invalid VOMS server host '{host}': expected hostname or hostname:port"
        ));
    }
    Ok(host)
}

/// Percent-encodes a single FQAN for the `fqans` query parameter while keeping standard FQAN
/// delimiters (`/`, `=`, `.`, `-`, `_`) readable.
fn encode_fqan(fqan: &str) -> Result<String, String> {
    let fqan = fqan.trim();
    if !fqan.starts_with('/') || fqan.len() < 2 || fqan.chars().any(char::is_control) {
        return Err(format!(
            "invalid FQAN '{fqan}': expected a non-empty path beginning with '/'"
        ));
    }
    let mut out = String::with_capacity(fqan.len());
    for byte in fqan.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'=' | b'.' | b'-' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    Ok(out)
}

/// Requests a DER-encoded VOMS Attribute Certificate from an explicit INDIGO IAM VOMS-AA `host`
/// (`hostname` or `hostname:port`) for one or more `fqans` (e.g., `&["/cms"]` or
/// `&["/cms/Role=production"]`) with a requested lifetime of `seconds`, authenticating over mTLS.
///
/// If `ca_dir` is provided, CA certificates in that directory are added to the TLS trust store.
pub fn attributes_from(
    host: &str,
    fqans: &[&str],
    seconds: u64,
    user: Loaded,
    ca_dir: Option<&str>,
) -> Result<Vec<u8>, String> {
    let host = valid_host(host)?;
    if fqans.is_empty() {
        return Err("at least one FQAN must be requested (e.g. \"/cms\")".into());
    }
    if seconds == 0 {
        return Err("attribute lifetime must be greater than zero seconds".into());
    }
    let encoded: Vec<String> = fqans
        .iter()
        .map(|fqan| encode_fqan(fqan))
        .collect::<Result<_, _>>()?;
    let label = fqans.join(",");
    let agent = grid_trust::agent(grid_trust::roots(ca_dir).0, Some(user))?;
    let url = format!(
        "https://{host}/generate-ac?fqans={}&lifetime={seconds}",
        encoded.join(",")
    );
    let refused = |reason: &str| {
        format!("The VOMS server {host} gave no attributes for {label}: {reason}")
    };
    let text = match agent.get(&url).call() {
        Ok(answer) => answer
            .into_string()
            .map_err(|e| format!("{host} stopped answering part way ({e}). Try again."))?,
        Err(ureq::Error::Status(code, answer)) => {
            let text = answer.into_string().unwrap_or_default();
            let reason = read_answer(&text).err().unwrap_or_default();
            return Err(format!(
                "{} (HTTP {code}). Verify your VO membership and linked certificate in your experiment's IAM portal.",
                refused(&reason)
            ));
        }
        Err(ureq::Error::Transport(failure)) => {
            let why = match grid_trust::tls_error(&failure) {
                Some(rustls::Error::AlertReceived(alert))
                    if grid_trust::refuses_certificate(*alert) =>
                {
                    "it refused your certificate; check that it is the one your organisation knows"
                        .into()
                }
                Some(error) => error.to_string(),
                None if grid_trust::timed_out(&failure) => "it did not answer in time".into(),
                None => failure.to_string(),
            };
            return Err(format!(
                "The VOMS server {host} could not be reached: {why}. Check your network and try again."
            ));
        }
    };
    read_answer(&text).map_err(|reason| refused(&reason))
}

/// Requests a DER-encoded VOMS Attribute Certificate for a known `organisation` listed in
/// [`SERVERS`] with a requested lifetime of `seconds`, authenticating with `user` over mTLS.
///
/// If `ca_dir` is provided, CA certificates in that directory are added to the TLS trust store.
pub fn attributes(
    organisation: &str,
    seconds: u64,
    user: Loaded,
    ca_dir: Option<&str>,
) -> Result<Vec<u8>, String> {
    let org = organisation.trim().to_ascii_lowercase();
    let known = SERVERS.iter().find(|(name, _)| *name == org);
    let Some((_, host)) = known else {
        let names: Vec<&str> = SERVERS.iter().map(|(name, _)| *name).collect();
        return Err(format!(
            "No VOMS server is known for {organisation}; known VOs are {} (or call attributes_from with an explicit host).",
            names.join(", ")
        ));
    };
    let fqan = format!("/{org}");
    attributes_from(host, &[&fqan], seconds, user, ca_dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_answer_gives_its_certificate_or_what_the_server_said() {
        let ac = "<?xml version=\"1.0\"?><voms><ac>MAMC&#13;\nAQE=</ac></voms>";
        assert_eq!(read_answer(ac).unwrap(), [0x30, 3, 2, 1, 1]);
        let broken = "it said nothing readable";
        assert!(
            read_answer("<voms><ac>TWFu</ac></voms>").is_err(),
            "{broken}"
        );
        assert!(read_answer("<voms><ac></ac></voms>").is_err());
        let error = "<voms><error><code>NoSuchUser</code><message>User unknown to this VO</message></error></voms>";
        assert_eq!(
            read_answer(error).unwrap_err(),
            "it said: User unknown to this VO"
        );
        assert_eq!(
            read_answer("<html>").unwrap_err(),
            "it gave no attribute certificate"
        );
        // Tag attributes and XML entities in error messages are handled cleanly.
        let with_attrs = "<voms><ac encoding=\"base64\">MAMC&#13;\nAQE=</ac></voms>";
        assert_eq!(read_answer(with_attrs).unwrap(), [0x30, 3, 2, 1, 1]);
        let escaped = "<voms><error><message xml:lang=\"en\">A &amp; B &lt;3&gt;</message></error></voms>";
        assert_eq!(read_answer(escaped).unwrap_err(), "it said: A & B <3>");
    }

    #[test]
    fn host_and_fqan_validation_rejects_malformed_inputs() {
        assert_eq!(
            valid_host("voms-cms-auth.cern.ch").unwrap(),
            "voms-cms-auth.cern.ch"
        );
        assert_eq!(
            valid_host("voms.example.org:15000").unwrap(),
            "voms.example.org:15000"
        );
        assert!(valid_host("").is_err());
        assert!(valid_host("evil.example/path").is_err());
        assert!(valid_host("user@evil.example").is_err());
        assert!(valid_host("evil.example:0").is_err());
        assert!(valid_host("evil.example:99999").is_err());

        assert_eq!(encode_fqan("/cms/Role=production").unwrap(), "/cms/Role=production");
        assert_eq!(encode_fqan("/cms/a b&c").unwrap(), "/cms/a%20b%26c");
        assert!(encode_fqan("cms").is_err());
        assert!(encode_fqan("/").is_err());
        assert!(encode_fqan("/cms\nfoo").is_err());
    }
}
