# voms-proxy

`voms-proxy` is a standalone library and command-line utility—implemented in Rust with native Python bindings—for discovering, inspecting, and generating RFC 3820 X.509 proxy certificates with Virtual Organization Membership Service (VOMS) attribute extensions for the Worldwide LHC Computing Grid (WLCG) and compatible grid infrastructures. It is implemented directly from published IETF RFCs, the Open Grid Forum (OGF) VOMS specification, and the INDIGO IAM VOMS Attribute Authority REST protocol, requiring no Globus, VOMS-clients, Java, OpenSSL, or local `/etc/grid-security/certificates` installation (CERN and IGTF trust roots are bundled via `grid-trust`).

## Quick Start

### 1. Install your grid certificate

Obtain a personal X.509 grid certificate (`.p12`) from your Certification Authority (for example, the CERN CA at <https://ca.cern.ch> or your national IGTF CA) and link it to your experiment's INDIGO IAM account.

`voms-proxy` reads PKCS #12 (`.p12`) bundles directly—no manual OpenSSL conversion is required for modern bundles:

```bash
mkdir -p ~/.globus
mv ~/Downloads/myCertificate.p12 ~/.globus/usercred.p12
chmod 600 ~/.globus/usercred.p12
```

If you prefer separate PEM files (or if your `.p12` uses legacy RC2 encryption), split it into `usercert.pem` and `userkey.pem` instead:

```bash
mkdir -p ~/.globus
openssl pkcs12 -in myCertificate.p12 -clcerts -nokeys -out ~/.globus/usercert.pem
openssl pkcs12 -in myCertificate.p12 -nocerts -out ~/.globus/userkey.pem
chmod 644 ~/.globus/usercert.pem
chmod 600 ~/.globus/userkey.pem
# With OpenSSL 3 and an older RC2-encrypted .p12, add -legacy to both commands.
```

### 2. Install `voms-proxy`

```bash
pip install voms-proxy
```

### 3. Initialize and inspect a proxy

```bash
# Create a 192-hour proxy (replace `cms` with `atlas`, `lhcb`, or `alice`)
voms-proxy init --voms cms --hours 192

# Inspect proxy status, identity, VO attributes, and remaining lifetime
voms-proxy info
```

By default, `voms-proxy init` writes the proxy atomically with mode `0600` to `$X509_USER_PROXY` if set, or `/tmp/x509up_u<uid>` on Unix—the standard location read automatically by XRootD, `uproot`/`fsspec-xrootd`, Rucio, CRAB, FTS, and other WLCG tools.

### Common CLI options

```bash
# Request a specific group or role
voms-proxy init --voms atlas:/atlas/Role=production --valid 24:00

# Query any INDIGO IAM VOMS-AA server directly (for other VOs)
voms-proxy init --server voms.example.org:443 --fqan /myvo --hours 12

# Create a plain RFC 3820 proxy without VOMS attributes
voms-proxy init --no-voms

# Machine-readable status or scriptable exit codes
voms-proxy info --vo cms --json
voms-proxy info --exists
voms-proxy info --timeleft

# List built-in VO server mappings
voms-proxy servers
```

## Supported Experiments and Virtual Organisations

Built-in INDIGO IAM VOMS-AA hostnames (HTTPS on port 443) are included for all four LHC collaborations:

| VO | Built-in VOMS-AA Host | Notes |
|---|---|---|
| `cms` | `voms-cms-auth.cern.ch` | Standard X.509/VOMS workflow (XRootD, CRAB, Rucio, EOS, FTS). |
| `atlas` | `voms-atlas-auth.cern.ch` | Standard X.509/VOMS workflow (Rucio, PanDA, FTS, grid storage). |
| `lhcb` | `voms-lhcb-auth.cern.ch` | Standard X.509/VOMS workflow (DIRAC, Rucio, EOS, grid storage). |
| `alice` | `voms-alice-auth.cern.ch` | WLCG VOMS/FTS/XRootD workflows; note that standard ALICE JAliEn user sessions (`alien.py`) authenticate via JAliEn tokens directly from `~/.globus` rather than VOMS proxies. |

Other VOs using an INDIGO IAM VOMS Attribute Authority can pass `--server HOST[:PORT] --fqan /<vo>` (or `fetch_attributes_from` in Python / `server::attributes_from` in Rust). Where experiments have transitioned specific workflows to WLCG OAuth2/OIDC JWT tokens (`oidc-agent` / `htgettoken`), those token flows remain separate from X.509 VOMS proxies.

## Python Library

```python
import voms_proxy

# Inspect the active proxy following standard grid search precedence
st = voms_proxy.status()
print(st.state, st.identity, st.organisation, st.seconds_left)

# Load end-entity credentials and create a 192-hour CMS VOMS proxy
source = voms_proxy.UserSource.find()
source.check_private()
passphrase = voms_proxy.read_passphrase("Grid certificate passphrase: ")
user = source.read(passphrase)

creds = voms_proxy.Credentials.chosen()
ac_der = voms_proxy.fetch_attributes("cms", user, lifetime=192 * 3600, ca_dir=creds.authorities)
made = voms_proxy.make_proxy(user, attributes=ac_der, lifetime=192 * 3600)
made.write(voms_proxy.default_proxy_path())
```

## Rust Usage

Add `voms-proxy = "0.2"` to `Cargo.toml`:

```rust,no_run
use std::path::Path;
use voms_proxy::{make, server, user, Credentials, Places};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Inspect an existing proxy following standard grid search rules.
    let credentials = Credentials::found(None, None, &Places::here());
    let status = voms_proxy::status(&credentials);
    println!(
        "state={}, identity={:?}, seconds_left={:?}",
        status.state, status.identity, status.seconds_left
    );

    // Load end-entity credentials and create a 192-hour CMS VOMS proxy.
    let globus_dir = Path::new(&std::env::var("HOME")?).join(".globus");
    let source = user::Source::find(&globus_dir, None, None)?;
    source.private()?;
    let passphrase = user::passphrase("Grid certificate passphrase: ")?;
    let identity = source.read(&passphrase)?;

    let lifetime_secs = 192 * 3600;
    let ac_der = server::attributes(
        "cms",
        lifetime_secs as u64,
        identity.loaded(),
        credentials.authorities.as_deref(),
    )?;
    let proxy = make::proxy(&identity, Some(&ac_der), voms_proxy::now(), lifetime_secs)?;
    make::write(Path::new("/tmp/x509up_u1000"), &proxy.text)?;
    Ok(())
}
```

## Security Model and Limitations

- **Cryptographic primitives**: Ephemeral 2048-bit RSA proxy keys are generated using the `rsa` crate with OS entropy (`getrandom`); all private-key signing and PBKDF2/SHA-1 derivations are performed with `ring`. Only RSA end-entity keys of at least 2048 bits are supported.
- **Memory zeroization**: Sensitive buffers owned directly by the Rust library (`user::Passphrase`, `user::User`, `pem::Block`, `make::Made`, raw proxy/credential file reads, and intermediate key-derivation buffers) are zeroized on drop via `zeroize`, and `make::proxy` pre-allocates exact PEM capacity to avoid reallocating key bytes. In Python, `User` and `MadeProxy.write(...)` keep private keys inside zeroizing Rust memory without copying them into Python strings; buffers managed by external layers (`rustls`, `stdin`, or explicit Python `str` copies such as `MadeProxy.text` and `read_passphrase()`) are outside this guarantee.
- **File security**: On Unix, proxy inspection verifies regular-file type, ownership (`geteuid`), and restrictive permissions (`mode & 0o077 == 0`) via single-open descriptor inspection, rejecting overly permissive or tampered files as `"unsafe"`.
- **VOMS signature verification**: Embedded VOMS Attribute Certificates are parsed for client-side status reporting only. Cryptographic verification of the Attribute Authority's signature is intentionally deferred to the receiving storage or compute endpoint.
- **Legacy formats**: Legacy PEM encryption headers (`Proc-Type: 4,ENCRYPTED`) and PKCS #12 archives encrypted with RC2 or RC4 are rejected; error diagnostics include the `openssl` conversion commands. PKCS #12 `macData` integrity tags are not separately verified beyond decryption and RSA key-certificate public-key matching.
- **Independent implementation**: This project is an independent clean-room implementation from public standards and is not an official WLCG, INFN, or Globus `voms-clients` release.
- **Platform support**: Default proxy path discovery (`/tmp/x509up_u<euid>`), Unix file ownership and permission checks (`0600`), and terminal echo suppression with full `sigaction` restoration during passphrase entry are implemented for Unix targets only.

## Specifications

This implementation follows the published standards below:

- S. Tuecke et al., *Internet X.509 Public Key Infrastructure (PKI) Proxy Certificate Profile*, RFC 3820 (2004).
- D. Cooper et al., *Internet X.509 Public Key Infrastructure Certificate and Certificate Revocation List (CRL) Profile*, RFC 5280 (2008).
- S. Farrell, R. Housley, and S. Turner, *An Internet Attribute Certificate Profile for Authorization*, RFC 5755 (2010).
- S. Turner, *Asymmetric Key Packages*, RFC 5958 (2010).
- K. Moriarty et al., *PKCS #12: Personal Information Exchange Syntax v1.1*, RFC 7292 (2014).
- S. Josefsson and S. Leonard, *Textual Encodings of PKIX, PKCS, and CMS Structures*, RFC 7468 (2015).
- K. Moriarty et al., *PKCS #5: Password-Based Cryptography Specification Version 2.1*, RFC 8018 (2017).
- V. Ciaschini, M. Venturi, and A. Ceccanti, *VOMS Attribute Certificate Format*, Open Grid Forum GFD-I.182 (2011).
- INDIGO IAM Documentation, *VOMS Attribute Authority Configuration*, <https://indigo-iam.github.io/v/current/docs/reference/configuration/voms-aa/>.

## License

Released under the MIT License; see [LICENSE](LICENSE). Source repositories: <https://github.com/derekgrove/voms-proxy> and <https://gitlab.cern.ch/dgrove/voms-proxy>.
