# voms-proxy

`voms-proxy` is a standalone library and command-line utility—implemented in Rust with native Python bindings—for discovering, inspecting, and generating X.509 proxy certificates with Virtual Organization Membership Service (VOMS) attribute extensions for the Worldwide LHC Computing Grid (WLCG) and compatible grid infrastructures. It is implemented directly from published IETF RFCs, the Open Grid Forum (OGF) VOMS specification, and the INDIGO IAM VOMS Attribute Authority REST protocol, without runtime or build-time dependencies on Globus, VOMS-clients, Java, or OpenSSL.

## Capabilities

Both the Rust crate and the Python package expose four operations corresponding to standard grid proxy workflows:

1. **Proxy discovery and inspection**: Locates an existing proxy certificate according to standard grid precedence—an explicitly configured path, the `X509_USER_PROXY` environment variable, or `/tmp/x509up_u<euid>` on Unix—enforces ownership, regular-file, and restrictive permission (`0600`) checks via single-open descriptor inspection, validates certificate-chain linkage and leaf key correspondence, parses embedded VOMS Attribute Certificates (ACs), and reports validity windows, end-entity identity, and Virtual Organisation (VO) membership.
2. **End-entity credential loading**: Locates and decrypts the user's X.509 end-entity certificate and RSA private key from either a PEM pair (`usercert.pem` / `userkey.pem`) or a PKCS #12 bundle (`.p12`, supporting both DER and indefinite-length BER encodings), implementing PBES2 (PBKDF2 with HMAC-SHA1/256/384/512 and AES-CBC or 3DES-CBC) and PKCS #12 PBE (SHA-1 with 2-key or 3-key 3DES-CBC).
3. **VOMS attribute retrieval**: Requests a signed VOMS Attribute Certificate over mutually authenticated TLS from an INDIGO IAM VOMS Attribute Authority (`/generate-ac`), with built-in hostnames for LHC VOs (`alice`, `atlas`, `cms`, `lhcb`) and explicit support for arbitrary VOMS-AA `host[:port]` endpoints and FQANs/roles.
4. **Proxy generation and persistence**: Generates a fresh 2048-bit RSA key pair, constructs and signs an RFC 3820 proxy certificate (with `KeyUsage`, `BasicConstraints`, `ProxyCertInfo` set to `id-ppl-inheritAll`, and an optional VOMS extension), and writes the resulting proxy bundle atomically with mode `0600` on Unix.

## Python Installation and Usage

Install from PyPI:

```bash
pip install voms-proxy
```

### Command-Line Interface

```bash
# Inspect an existing proxy (human-readable or JSON)
voms-proxy info
voms-proxy info --vo cms --json

# Create a 192-hour CMS proxy (prompts for passphrase on TTY without echo)
voms-proxy init --voms cms --hours 192

# Request a specific role or custom INDIGO IAM VOMS-AA server
voms-proxy init --voms cms:/cms/Role=production --valid 24:00
voms-proxy init --server voms-atlas-auth.cern.ch --fqan /atlas --hours 12

# List built-in VO server mappings
voms-proxy servers
```

### Python Library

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

Released under the MIT License; see [LICENSE](LICENSE). Source repository: <https://gitlab.cern.ch/dgrove/voms-proxy>.
