# voms-proxy

VOMS grid proxies without the VOMS clients: find the proxy a user has (the path given,
`X509_USER_PROXY`, then `/tmp/x509up_u<uid>`), refuse an unsafe file, and say what state it is in
(subject, time left, the VO and when its attributes end); or make one: read the user's
certificate (`usercert.pem` and `userkey.pem`, or a `.p12`), ask the VO's VOMS server for its
attribute certificate, and build an RFC 3820 proxy as `voms-proxy-init` lays it out.

```rust,no_run
use voms_proxy::{make, server, user, Credentials, Places};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let found = Credentials::found(None, None, &Places::here());
    let status = voms_proxy::status(&found);
    println!("{}: {:?}, {:?} s left", status.state, status.identity, status.seconds_left);

    // A new 192-hour proxy for CMS.
    let globus = std::path::Path::new(&std::env::var("HOME")?).join(".globus");
    let me = user::Source::find(&globus, None, None)?.read(&user::passphrase("Passphrase: ")?)?;
    let hours = 192 * 3600;
    let attributes = server::attributes("cms", hours as u64, me.loaded(), None)?;
    let made = make::proxy(&me, Some(&attributes), voms_proxy::now(), hours)?;
    make::write(std::path::Path::new("/tmp/x509up_u1000"), &made.text)?;
    Ok(())
}
```

The proxy's key is RSA 2048 (generated with `rsa`, signed with `ring`); keys are wiped from
memory when dropped and never printed. The VOMS attributes in a proxy are read as it states them;
their signature is left to the storage that receives them.

Part of [hep-crates](https://gitlab.cern.ch/dgrove/hep-crates), Rust tools for high-energy
physics that are published one crate per tool. Licensed under the MIT license.
