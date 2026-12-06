//! PyO3 bindings exposing the `voms-proxy` Rust library to Python (`voms_proxy._native`).

use pyo3::create_exception;
use pyo3::exceptions::PyException;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict};
use std::collections::HashMap;
use std::path::PathBuf;

create_exception!(_native, VomsProxyError, PyException);

fn py_err(message: impl std::fmt::Display) -> PyErr {
    VomsProxyError::new_err(message.to_string())
}

/// Environment and platform default search locations for grid credentials.
#[pyclass(name = "Places")]
#[derive(Clone)]
struct PyPlaces {
    inner: voms_proxy::Places,
}

#[pymethods]
impl PyPlaces {
    #[new]
    #[pyo3(signature = (proxy_variable=None, usual_proxy=None, authorities_variable=None, usual_authorities=None))]
    fn new(
        proxy_variable: Option<String>,
        usual_proxy: Option<String>,
        authorities_variable: Option<String>,
        usual_authorities: Option<String>,
    ) -> Self {
        Self {
            inner: voms_proxy::Places {
                proxy_variable,
                usual_proxy,
                authorities_variable,
                usual_authorities,
            },
        }
    }

    #[classmethod]
    fn here(_cls: &Bound<'_, pyo3::types::PyType>) -> Self {
        Self {
            inner: voms_proxy::Places::here(),
        }
    }

    #[getter]
    fn proxy_variable(&self) -> Option<String> {
        self.inner.proxy_variable.clone()
    }

    #[getter]
    fn usual_proxy(&self) -> Option<String> {
        self.inner.usual_proxy.clone()
    }

    #[getter]
    fn authorities_variable(&self) -> Option<String> {
        self.inner.authorities_variable.clone()
    }

    #[getter]
    fn usual_authorities(&self) -> Option<String> {
        self.inner.usual_authorities.clone()
    }

    fn __repr__(&self) -> String {
        format!("{:?}", self.inner)
    }
}

/// Resolved grid credential paths and optional target Virtual Organisation.
#[pyclass(name = "Credentials")]
#[derive(Clone)]
struct PyCredentials {
    inner: voms_proxy::Credentials,
}

#[pymethods]
impl PyCredentials {
    #[new]
    #[pyo3(signature = (proxy=None, authorities=None, experiment=None, places=None))]
    fn new(
        proxy: Option<String>,
        authorities: Option<String>,
        experiment: Option<String>,
        places: Option<PyPlaces>,
    ) -> Self {
        let resolved_places = places.map_or_else(voms_proxy::Places::here, |p| p.inner);
        let inner =
            voms_proxy::Credentials::found(proxy, authorities, &resolved_places)
                .for_experiment(experiment);
        Self { inner }
    }

    #[classmethod]
    #[pyo3(signature = (proxy=None, authorities=None, places=None, experiment=None))]
    fn found(
        _cls: &Bound<'_, pyo3::types::PyType>,
        proxy: Option<String>,
        authorities: Option<String>,
        places: Option<PyPlaces>,
        experiment: Option<String>,
    ) -> Self {
        Self::new(proxy, authorities, experiment, places)
    }

    #[classmethod]
    #[pyo3(signature = (proxy=None, authorities=None, experiment=None))]
    fn chosen(
        _cls: &Bound<'_, pyo3::types::PyType>,
        proxy: Option<String>,
        authorities: Option<String>,
        experiment: Option<String>,
    ) -> Self {
        Self {
            inner: voms_proxy::Credentials::chosen(proxy, authorities).for_experiment(experiment),
        }
    }

    fn for_experiment(&self, experiment: Option<String>) -> Self {
        Self {
            inner: self.inner.clone().for_experiment(experiment),
        }
    }

    #[getter]
    fn proxy(&self) -> Option<String> {
        self.inner.proxy.clone()
    }

    #[getter]
    fn rule(&self) -> Option<&'static str> {
        self.inner.rule
    }

    #[getter]
    fn tried(&self) -> Vec<String> {
        self.inner.tried.clone()
    }

    #[getter]
    fn authorities(&self) -> Option<String> {
        self.inner.authorities.clone()
    }

    #[getter]
    fn experiment(&self) -> Option<String> {
        self.inner.experiment.clone()
    }

    fn __repr__(&self) -> String {
        format!("{:?}", self.inner)
    }
}

/// Diagnostic summary of a grid proxy certificate and its embedded VOMS attributes.
#[pyclass(name = "Status")]
#[derive(Clone)]
struct PyStatus {
    inner: voms_proxy::Status,
}

#[pymethods]
impl PyStatus {
    #[getter]
    fn state(&self) -> &'static str {
        self.inner.state
    }

    #[getter]
    fn path(&self) -> Option<String> {
        self.inner.path.clone()
    }

    #[getter]
    fn rule(&self) -> Option<&'static str> {
        self.inner.rule
    }

    #[getter]
    fn tried(&self) -> Vec<String> {
        self.inner.tried.clone()
    }

    #[getter]
    fn identity(&self) -> Option<String> {
        self.inner.identity.clone()
    }

    #[getter]
    fn expires(&self) -> Option<String> {
        self.inner.expires.clone()
    }

    #[getter]
    fn seconds_left(&self) -> Option<i64> {
        self.inner.seconds_left
    }

    #[getter]
    fn organisation(&self) -> Option<String> {
        self.inner.organisation.clone()
    }

    #[getter]
    fn attributes_expire(&self) -> Option<String> {
        self.inner.attributes_expire.clone()
    }

    #[getter]
    fn attributes_left(&self) -> Option<i64> {
        self.inner.attributes_left
    }

    #[getter]
    fn warning(&self) -> Option<String> {
        self.inner.warning.clone()
    }

    #[getter]
    fn message(&self) -> String {
        self.inner.message.clone()
    }

    #[getter]
    fn renew(&self) -> bool {
        self.inner.renew
    }

    #[getter]
    fn usable(&self) -> bool {
        self.inner.usable()
    }

    fn to_dict<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let dict = PyDict::new(py);
        dict.set_item("state", self.inner.state)?;
        dict.set_item("usable", self.inner.usable())?;
        dict.set_item("path", &self.inner.path)?;
        dict.set_item("rule", self.inner.rule)?;
        dict.set_item("tried", &self.inner.tried)?;
        dict.set_item("identity", &self.inner.identity)?;
        dict.set_item("expires", &self.inner.expires)?;
        dict.set_item("seconds_left", self.inner.seconds_left)?;
        dict.set_item("organisation", &self.inner.organisation)?;
        dict.set_item("attributes_expire", &self.inner.attributes_expire)?;
        dict.set_item("attributes_left", self.inner.attributes_left)?;
        dict.set_item("warning", &self.inner.warning)?;
        dict.set_item("message", &self.inner.message)?;
        dict.set_item("renew", self.inner.renew)?;
        Ok(dict)
    }

    fn __repr__(&self) -> String {
        format!(
            "Status(state={:?}, path={:?}, identity={:?}, organisation={:?}, seconds_left={:?})",
            self.inner.state,
            self.inner.path,
            self.inner.identity,
            self.inner.organisation,
            self.inner.seconds_left
        )
    }
}

/// VOMS group/role attributes parsed from a proxy certificate extension.
#[pyclass(name = "VomsAttributes")]
#[derive(Clone)]
struct PyVomsAttributes {
    inner: voms_proxy::der::Attributes,
}

#[pymethods]
impl PyVomsAttributes {
    #[getter]
    fn organisation(&self) -> String {
        self.inner.organisation.clone()
    }

    #[getter]
    fn names(&self) -> Vec<String> {
        self.inner.names.clone()
    }

    #[getter]
    fn not_before(&self) -> i64 {
        self.inner.not_before
    }

    #[getter]
    fn not_after(&self) -> i64 {
        self.inner.not_after
    }

    fn __repr__(&self) -> String {
        format!("{:?}", self.inner)
    }
}

/// Metadata parsed from a DER-encoded X.509 certificate.
#[pyclass(name = "CertificateInfo")]
#[derive(Clone)]
struct PyCertificateInfo {
    inner: voms_proxy::der::Certificate,
}

#[pymethods]
impl PyCertificateInfo {
    #[getter]
    fn subject(&self) -> String {
        self.inner.subject.clone()
    }

    #[getter]
    fn issuer(&self) -> String {
        self.inner.issuer.clone()
    }

    #[getter]
    fn not_before(&self) -> i64 {
        self.inner.not_before
    }

    #[getter]
    fn not_after(&self) -> i64 {
        self.inner.not_after
    }

    #[getter]
    fn proxy(&self) -> bool {
        self.inner.proxy
    }

    #[getter]
    fn attributes(&self) -> Option<PyVomsAttributes> {
        self.inner
            .attributes
            .clone()
            .map(|inner| PyVomsAttributes { inner })
    }

    fn __repr__(&self) -> String {
        format!("{:?}", self.inner)
    }
}

/// A single decoded PEM encapsulation block.
#[pyclass(name = "PemBlock")]
struct PyPemBlock {
    label: String,
    headers: Vec<String>,
    der: Vec<u8>,
}

impl Drop for PyPemBlock {
    fn drop(&mut self) {
        voms_proxy::wipe(&mut self.der);
    }
}

#[pymethods]
impl PyPemBlock {
    #[getter]
    fn label(&self) -> String {
        self.label.clone()
    }

    #[getter]
    fn headers(&self) -> Vec<String> {
        self.headers.clone()
    }

    #[getter]
    fn der<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.der)
    }

    fn __repr__(&self) -> String {
        format!(
            "PemBlock(label={:?}, headers={}, der_len={})",
            self.label,
            self.headers.len(),
            self.der.len()
        )
    }
}

/// Decrypted user X.509 certificate chain and private key held in zeroizing Rust memory.
#[pyclass(name = "User")]
struct PyUser {
    inner: voms_proxy::user::User,
}

#[pymethods]
impl PyUser {
    #[getter]
    fn certificate_der<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.inner.certificate)
    }

    #[getter]
    fn above_der<'py>(&self, py: Python<'py>) -> Vec<Bound<'py, PyBytes>> {
        self.inner
            .above
            .iter()
            .map(|c| PyBytes::new(py, c))
            .collect()
    }

    fn subject(&self) -> Option<String> {
        voms_proxy::der::read(&self.inner.certificate).map(|cert| cert.subject)
    }

    fn __repr__(&self) -> String {
        format!("{:?}", self.inner)
    }
}

/// On-disk location of a user's X.509 certificate and private key (PEM pair or PKCS #12 bundle).
#[pyclass(name = "UserSource")]
#[derive(Clone)]
struct PyUserSource {
    inner: voms_proxy::user::Source,
}

#[pymethods]
impl PyUserSource {
    #[classmethod]
    #[pyo3(signature = (globus_dir=None, certificate=None, key=None))]
    fn find(
        _cls: &Bound<'_, pyo3::types::PyType>,
        globus_dir: Option<PathBuf>,
        certificate: Option<String>,
        key: Option<String>,
    ) -> PyResult<Self> {
        let dir = match globus_dir {
            Some(path) => path,
            None => default_globus_dir()?,
        };
        let inner = voms_proxy::user::Source::find(&dir, certificate, key).map_err(py_err)?;
        Ok(Self { inner })
    }

    #[getter]
    fn kind(&self) -> &'static str {
        match self.inner {
            voms_proxy::user::Source::Pem { .. } => "pem",
            voms_proxy::user::Source::P12(_) => "p12",
        }
    }

    #[getter]
    fn key_path(&self) -> String {
        self.inner.key().to_string_lossy().into_owned()
    }

    #[getter]
    fn certificate_path(&self) -> Option<String> {
        match &self.inner {
            voms_proxy::user::Source::Pem { certificate, .. } => {
                Some(certificate.to_string_lossy().into_owned())
            }
            voms_proxy::user::Source::P12(path) => Some(path.to_string_lossy().into_owned()),
        }
    }

    fn check_private(&self) -> PyResult<()> {
        self.inner.private().map_err(py_err)
    }

    fn is_encrypted(&self) -> PyResult<bool> {
        self.inner.encrypted().map_err(py_err)
    }

    #[pyo3(signature = (passphrase=""))]
    fn read(&self, py: Python<'_>, passphrase: &str) -> PyResult<PyUser> {
        let source = self.inner.clone();
        let secret = zeroize::Zeroizing::new(passphrase.to_owned());
        let user = py
            .allow_threads(move || source.read(&secret))
            .map_err(py_err)?;
        Ok(PyUser { inner: user })
    }

    fn __repr__(&self) -> String {
        format!("{:?}", self.inner)
    }
}

/// Newly constructed RFC 3820 proxy bundle whose PEM buffer is zeroized on drop.
#[pyclass(name = "MadeProxy")]
struct PyMadeProxy {
    inner: voms_proxy::make::Made,
}

#[pymethods]
impl PyMadeProxy {
    #[getter]
    fn not_after(&self) -> i64 {
        self.inner.not_after
    }

    #[getter]
    fn text(&self) -> String {
        self.inner.text.clone()
    }

    fn write(&self, path: PathBuf) -> PyResult<()> {
        voms_proxy::make::write(&path, &self.inner.text).map_err(py_err)
    }

    fn __repr__(&self) -> String {
        format!("{:?}", self.inner)
    }
}

fn default_globus_dir() -> PyResult<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(|home| PathBuf::from(home).join(".globus"))
        .ok_or_else(|| py_err("HOME is not set; specify globus_dir explicitly"))
}

/// Evaluates the proxy referenced by `credentials` (defaulting to standard grid discovery).
#[pyfunction]
#[pyo3(signature = (credentials=None, now=None))]
fn status(credentials: Option<PyCredentials>, now: Option<i64>) -> PyStatus {
    let creds = credentials.map_or_else(
        || voms_proxy::Credentials::found(None, None, &voms_proxy::Places::here()),
        |c| c.inner,
    );
    let ts = now.unwrap_or_else(voms_proxy::now);
    let (st, _) = voms_proxy::examine(&creds, ts);
    PyStatus { inner: st }
}

/// Returns the Virtual Organisation of a valid proxy's VOMS attributes, or `None`.
#[pyfunction]
#[pyo3(signature = (credentials=None))]
fn organisation(credentials: Option<PyCredentials>) -> Option<String> {
    let creds = credentials.map_or_else(
        || voms_proxy::Credentials::found(None, None, &voms_proxy::Places::here()),
        |c| c.inner,
    );
    voms_proxy::organisation(&creds)
}

/// Returns the built-in mapping of Virtual Organisation names to INDIGO IAM VOMS-AA hostnames.
#[pyfunction]
fn known_servers() -> HashMap<String, String> {
    voms_proxy::server::SERVERS
        .iter()
        .map(|(vo, host)| ((*vo).to_owned(), (*host).to_owned()))
        .collect()
}

/// Fetches a DER-encoded VOMS Attribute Certificate for a known VO in `known_servers()`.
#[pyfunction]
#[pyo3(signature = (organisation, user, lifetime=43200, ca_dir=None))]
fn fetch_attributes<'py>(
    py: Python<'py>,
    organisation: &str,
    user: &PyUser,
    lifetime: u64,
    ca_dir: Option<String>,
) -> PyResult<Bound<'py, PyBytes>> {
    let org = organisation.to_owned();
    let loaded = user.inner.loaded();
    let der = py
        .allow_threads(move || {
            voms_proxy::server::attributes(&org, lifetime, loaded, ca_dir.as_deref())
        })
        .map_err(py_err)?;
    Ok(PyBytes::new(py, &der))
}

/// Fetches a DER-encoded VOMS Attribute Certificate from an explicit INDIGO IAM VOMS-AA host.
#[pyfunction]
#[pyo3(signature = (host, fqans, user, lifetime=43200, ca_dir=None))]
fn fetch_attributes_from<'py>(
    py: Python<'py>,
    host: &str,
    fqans: Vec<String>,
    user: &PyUser,
    lifetime: u64,
    ca_dir: Option<String>,
) -> PyResult<Bound<'py, PyBytes>> {
    let host = host.to_owned();
    let loaded = user.inner.loaded();
    let der = py
        .allow_threads(move || {
            let refs: Vec<&str> = fqans.iter().map(String::as_str).collect();
            voms_proxy::server::attributes_from(&host, &refs, lifetime, loaded, ca_dir.as_deref())
        })
        .map_err(py_err)?;
    Ok(PyBytes::new(py, &der))
}

/// Generates a new RFC 3820 proxy certificate signed by `user`.
#[pyfunction]
#[pyo3(signature = (user, attributes=None, lifetime=43200, now=None))]
fn make_proxy(
    py: Python<'_>,
    user: &PyUser,
    attributes: Option<Vec<u8>>,
    lifetime: i64,
    now: Option<i64>,
) -> PyResult<PyMadeProxy> {
    let ts = now.unwrap_or_else(voms_proxy::now);
    let inner = py
        .allow_threads(|| voms_proxy::make::proxy(&user.inner, attributes.as_deref(), ts, lifetime))
        .map_err(py_err)?;
    Ok(PyMadeProxy { inner })
}

/// Atomically writes a PEM proxy bundle to `path` with mode `0600` on Unix.
#[pyfunction]
fn write_proxy(path: PathBuf, text: &str) -> PyResult<()> {
    voms_proxy::make::write(&path, text).map_err(py_err)
}

/// Prompts for a passphrase on stderr with terminal echo suppressed on Unix.
#[pyfunction]
#[pyo3(signature = (prompt="Grid certificate passphrase: "))]
fn read_passphrase(py: Python<'_>, prompt: &str) -> PyResult<String> {
    let prompt = prompt.to_owned();
    let secret = py
        .allow_threads(move || voms_proxy::user::passphrase(&prompt))
        .map_err(py_err)?;
    Ok(secret.as_str().to_owned())
}

/// Parses a single DER-encoded X.509 certificate into [`CertificateInfo`].
#[pyfunction]
fn read_certificate(der: &[u8]) -> Option<PyCertificateInfo> {
    voms_proxy::der::read(der).map(|inner| PyCertificateInfo { inner })
}

/// Extracts all valid PEM blocks from `text` in order.
#[pyfunction]
fn parse_pem(text: &str) -> Vec<PyPemBlock> {
    voms_proxy::pem::blocks(text)
        .into_iter()
        .map(|mut block| PyPemBlock {
            label: std::mem::take(&mut block.label),
            headers: std::mem::take(&mut block.headers),
            der: std::mem::take(&mut block.der),
        })
        .collect()
}

/// Returns the current UNIX timestamp in seconds.
#[pyfunction]
fn now() -> i64 {
    voms_proxy::now()
}

/// Formats a UNIX timestamp in seconds as ISO 8601 UTC text.
#[pyfunction]
fn utc(seconds: i64) -> String {
    voms_proxy::utc(seconds)
}

/// Returns the default proxy output path (`$X509_USER_PROXY`, otherwise `/tmp/x509up_u<euid>` on Unix).
#[pyfunction]
fn default_proxy_path() -> Option<String> {
    let places = voms_proxy::Places::here();
    places
        .proxy_variable
        .filter(|s| !s.trim().is_empty())
        .or(places.usual_proxy)
}

#[pymodule]
fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    m.add("VomsProxyError", m.py().get_type::<VomsProxyError>())?;
    m.add_class::<PyPlaces>()?;
    m.add_class::<PyCredentials>()?;
    m.add_class::<PyStatus>()?;
    m.add_class::<PyVomsAttributes>()?;
    m.add_class::<PyCertificateInfo>()?;
    m.add_class::<PyPemBlock>()?;
    m.add_class::<PyUser>()?;
    m.add_class::<PyUserSource>()?;
    m.add_class::<PyMadeProxy>()?;
    m.add_function(wrap_pyfunction!(status, m)?)?;
    m.add_function(wrap_pyfunction!(organisation, m)?)?;
    m.add_function(wrap_pyfunction!(known_servers, m)?)?;
    m.add_function(wrap_pyfunction!(fetch_attributes, m)?)?;
    m.add_function(wrap_pyfunction!(fetch_attributes_from, m)?)?;
    m.add_function(wrap_pyfunction!(make_proxy, m)?)?;
    m.add_function(wrap_pyfunction!(write_proxy, m)?)?;
    m.add_function(wrap_pyfunction!(read_passphrase, m)?)?;
    m.add_function(wrap_pyfunction!(read_certificate, m)?)?;
    m.add_function(wrap_pyfunction!(parse_pem, m)?)?;
    m.add_function(wrap_pyfunction!(now, m)?)?;
    m.add_function(wrap_pyfunction!(utc, m)?)?;
    m.add_function(wrap_pyfunction!(default_proxy_path, m)?)?;
    Ok(())
}
