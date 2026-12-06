//! PEM encoding and decoding (RFC 7468), including support for legacy RFC 1421 encapsulation
//! headers (e.g., `Proc-Type`, `DEK-Info`) used by older OpenSSL private keys.

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// A single decoded PEM encapsulation block.
pub struct Block {
    /// Encapsulation label appearing between `-----BEGIN ` and `-----`.
    pub label: String,
    /// Raw RFC 1421 header lines (such as `Proc-Type: 4,ENCRYPTED`), if present.
    pub headers: Vec<String>,
    /// Base64-decoded DER payload.
    pub der: Vec<u8>,
}

impl Drop for Block {
    /// Zeroizes the decoded payload in case the block contains private key material.
    fn drop(&mut self) {
        crate::wipe(&mut self.der);
    }
}

/// Decodes standard Base64 text, ignoring ASCII whitespace. Returns `None` on invalid syntax.
pub fn decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let (mut bits, mut held, mut pad) = (0_u32, 0_u32, 0_u32);
    let mut symbols = 0_usize;
    for &c in text.as_bytes() {
        if c.is_ascii_whitespace() {
            continue;
        }
        if c == b'=' {
            pad += 1;
            continue;
        }
        if pad > 0 {
            return None;
        }
        bits = bits << 6 | ALPHABET.iter().position(|&a| a == c)? as u32;
        held += 6;
        symbols += 1;
        if held >= 8 {
            held -= 8;
            out.push((bits >> held) as u8);
            bits &= (1 << held) - 1;
        }
    }
    // Six bits left over is a single trailing base64 symbol, which cannot encode a valid byte sequence.
    if held == 6 {
        return None;
    }
    if pad > 0 {
        let expected_pad = match held {
            2 => 1,
            4 => 2,
            _ => return None,
        };
        if pad != expected_pad || !(symbols + pad as usize).is_multiple_of(4) {
            return None;
        }
    }
    Some(out)
}

/// Exact byte length emitted by [`write_block`] for a given label and DER payload length.
pub(crate) fn block_len(label: &str, der_len: usize) -> usize {
    let groups = der_len.div_ceil(3);
    let base64_chars = groups * 4;
    let newlines = if groups == 0 {
        1
    } else {
        groups.div_ceil(16)
    };
    // "-----BEGIN " (11) + label + "-----\n" (6) + body + "-----END " (9) + label + "-----\n" (6)
    32 + label.len() * 2 + base64_chars + newlines
}

/// Appends Base64 text (64 characters per line, trailing newline) directly into `out`.
pub(crate) fn encode_into(out: &mut String, bytes: &[u8]) {
    for (index, chunk) in bytes.chunks(3).enumerate() {
        if index > 0 && index % 16 == 0 {
            out.push('\n');
        }
        let n = chunk.iter().fold(0_u32, |n, &b| n << 8 | b as u32) << (8 * (3 - chunk.len()));
        for k in 0..4 {
            let digit = ALPHABET[(n >> (18 - 6 * k) & 63) as usize];
            out.push(if k <= chunk.len() { digit as char } else { '=' });
        }
    }
    out.push('\n');
}

/// Appends one RFC 7468 PEM block directly into `out` without intermediate allocations.
pub(crate) fn write_block(out: &mut String, label: &str, der: &[u8]) {
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    encode_into(out, der);
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
}

/// Encodes `bytes` as Base64 wrapped at 64 characters per line, terminated with a newline.
pub fn encode(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 4 / 3 + bytes.len() / 48 + 4);
    encode_into(&mut text, bytes);
    text
}

/// Formats DER-encoded bytes as an RFC 7468 PEM block with the specified `label`.
pub fn block(label: &str, der: &[u8]) -> String {
    let mut out = String::with_capacity(block_len(label, der.len()));
    write_block(&mut out, label, der);
    out
}

/// Extracts all validly Base64-encoded PEM blocks from `text` in order of appearance.
/// Blocks missing a matching `-----END ...-----` delimiter or failing Base64 decoding are skipped.
pub fn blocks(text: &str) -> Vec<Block> {
    let mut found = Vec::new();
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        let label = line.trim().strip_prefix("-----BEGIN ");
        let Some(label) = label.and_then(|label| label.strip_suffix("-----")) else {
            continue;
        };
        let end = format!("-----END {label}-----");
        // Pre-allocate to avoid reallocating key Base64 text before it is zeroized.
        let (mut headers, mut body) = (Vec::new(), String::with_capacity(text.len()));
        let mut closed = false;
        for line in lines.by_ref() {
            let line = line.trim();
            if line == end {
                closed = true;
                break;
            }
            if body.is_empty() && line.contains(':') {
                headers.push(line.to_owned());
            } else {
                body.push_str(line);
            }
        }
        let der = closed.then(|| decode(&body)).flatten();
        crate::wipe(&mut body.into_bytes());
        if let Some(der) = der {
            let label = label.to_owned();
            found.push(Block {
                label,
                headers,
                der,
            });
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_round_trips_every_length_and_reads_padding() {
        for length in 0..200 {
            let bytes: Vec<u8> = (0..length).map(|i| (i * 37 + 11) as u8).collect();
            assert_eq!(decode(&encode(&bytes)).unwrap(), bytes, "length {length}");
        }
        assert_eq!(decode("TWFu").unwrap(), b"Man");
        assert_eq!(decode("TWE=").unwrap(), b"Ma");
        assert_eq!(decode("TQ==\n").unwrap(), b"M");
        assert!(decode("TQ==TQ").is_none(), "text after the padding");
        assert!(decode("T*Q=").is_none());
        assert!(
            decode("TWFuT").is_none(),
            "cut off part way through a group"
        );
        assert!(decode("====").is_none(), "padding with no data");
        assert!(decode("TWFu=").is_none(), "unexpected trailing padding");
        assert_eq!(
            encode(&[0; 48]).lines().map(str::len).collect::<Vec<_>>(),
            [64]
        );
        for length in 0..200 {
            let bytes = vec![0x5a_u8; length];
            let rendered = block("CERTIFICATE", &bytes);
            assert_eq!(
                rendered.len(),
                block_len("CERTIFICATE", length),
                "exact block_len for {length} bytes"
            );
        }
    }

    #[test]
    fn truncated_pem_block_without_end_delimiter_is_skipped() {
        let truncated = "-----BEGIN CERTIFICATE-----\nTWFu\n";
        assert!(blocks(truncated).is_empty());
    }

    #[test]
    fn blocks_keep_their_labels_and_headers() {
        let text = format!(
            "Bag Attributes\n{}-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\
             DEK-Info: DES-EDE3-CBC,00\n\nTWFu\n-----END RSA PRIVATE KEY-----\n",
            block("CERTIFICATE", b"cert")
        );
        let found = blocks(&text);
        assert_eq!(found.len(), 2);
        assert_eq!(
            (found[0].label.as_str(), found[0].der.as_slice()),
            ("CERTIFICATE", &b"cert"[..])
        );
        assert_eq!(found[1].label, "RSA PRIVATE KEY");
        assert_eq!(
            found[1].headers,
            ["Proc-Type: 4,ENCRYPTED", "DEK-Info: DES-EDE3-CBC,00"]
        );
        assert_eq!(found[1].der, b"Man");
    }
}
