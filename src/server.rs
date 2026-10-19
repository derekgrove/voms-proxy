//! Ask a VOMS server for the attribute certificate a proxy carries, in the REST form the VOMS
//! attribute authority of INDIGO IAM serves: `GET /generate-ac?fqans=/<vo>&lifetime=<seconds>`
//! over HTTPS with the user's own certificate, answered `<voms><ac>base64</ac></voms>` or
//! `<voms><error><code>…</code><message>…</message></error></voms>`.
//! Checked against CMS's server on 2026-10-19 (port 443; the old port 15000 does not answer).
//! Documentation: <https://indigo-iam.github.io/v/current/docs/reference/configuration/voms-aa/>

use grid_proxy::Loaded;

/// The VOMS server of each organisation known here.
pub const SERVERS: &[(&str, &str)] = &[("cms", "voms-cms-auth.cern.ch")];

/// The text between `<tag>` and `</tag>`, when the answer has it.
fn between<'a>(text: &'a str, tag: &str) -> Option<&'a str> {
    let start = text.find(&format!("<{tag}>"))? + tag.len() + 2;
    let end = text[start..].find(&format!("</{tag}>"))? + start;
    Some(&text[start..end])
}

/// The attribute certificate in a server's answer, or what the server said instead.
pub fn read_answer(text: &str) -> Result<Vec<u8>, String> {
    if let Some(ac) = between(text, "ac") {
        let ac = ac.replace("&#13;", "").replace("&#10;", "");
        let ac = grid_proxy::pem::decode(&ac).filter(|ac| grid_proxy::der::whole(ac));
        return ac.ok_or_else(|| "its attribute certificate could not be read".into());
    }
    let said = between(text, "message").or_else(|| between(text, "code"));
    Err(
        said.map_or("it gave no attribute certificate".into(), |said| {
            format!("it said: {}", said.trim())
        }),
    )
}

/// Ask the organisation's VOMS server for its attributes, valid `seconds`, presenting the
/// user's certificate and key; `ca_dir` is a folder of extra authorities to trust.
pub fn attributes(
    organisation: &str,
    seconds: u64,
    user: Loaded,
    ca_dir: Option<&str>,
) -> Result<Vec<u8>, String> {
    let known = SERVERS.iter().find(|(name, _)| *name == organisation);
    let Some((_, host)) = known else {
        let names: Vec<&str> = SERVERS.iter().map(|(name, _)| *name).collect();
        return Err(format!(
            "No VOMS server is known for {organisation}; the ones known are {}.",
            names.join(", ")
        ));
    };
    let agent = grid_trust::agent(grid_trust::roots(ca_dir).0, Some(user))?;
    let url = format!("https://{host}/generate-ac?fqans=/{organisation}&lifetime={seconds}");
    let refused = |text: &str| {
        format!(
            "The VOMS server {host} gave no attributes for {organisation}: {}",
            read_answer(text).err().unwrap_or_default()
        )
    };
    let text = match agent.get(&url).call() {
        Ok(answer) => answer
            .into_string()
            .map_err(|e| format!("{host} stopped answering part way ({e}). Try again."))?,
        Err(ureq::Error::Status(code, answer)) => {
            let text = answer.into_string().unwrap_or_default();
            return Err(format!("{} (HTTP {code}). Check that you are a member of {organisation} at https://{host}.", refused(&text)));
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
            return Err(format!("The VOMS server {host} could not be reached: {why}. Check your network and try again."));
        }
    };
    read_answer(&text).map_err(|_| refused(&text))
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
    }
}
