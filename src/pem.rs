//! PEM text: base64 blocks between `-----BEGIN …-----` and `-----END …-----` lines (RFC 7468),
//! with the `Name: value` headers old OpenSSL keys carry (RFC 1421).

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// One block of PEM text.
pub struct Block {
    pub label: String,
    /// Header lines such as `Proc-Type: 4,ENCRYPTED`, as written.
    pub headers: Vec<String>,
    pub der: Vec<u8>,
}

impl Drop for Block {
    /// A block may hold a private key: its bytes are wiped.
    fn drop(&mut self) {
        crate::wipe(&mut self.der);
    }
}

/// Decode base64 text, skipping whitespace; None when it is not base64.
pub fn decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let (mut bits, mut held, mut ended) = (0_u32, 0_u32, false);
    for &c in text.as_bytes() {
        if c.is_ascii_whitespace() {
            continue;
        }
        if c == b'=' {
            ended = true;
            continue;
        }
        if ended {
            return None;
        }
        bits = bits << 6 | ALPHABET.iter().position(|&a| a == c)? as u32;
        held += 6;
        if held >= 8 {
            held -= 8;
            out.push((bits >> held) as u8);
            bits &= (1 << held) - 1;
        }
    }
    // Six bits left over is a character of its own, which no length of bytes encodes to.
    (held != 6).then_some(out)
}

/// Encode bytes as base64 in lines of 64 characters, each ending in a newline.
pub fn encode(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 4 / 3 + bytes.len() / 48 + 4);
    for (index, chunk) in bytes.chunks(3).enumerate() {
        if index > 0 && index % 16 == 0 {
            text.push('\n');
        }
        let n = chunk.iter().fold(0_u32, |n, &b| n << 8 | b as u32) << (8 * (3 - chunk.len()));
        for k in 0..4 {
            let digit = ALPHABET[(n >> (18 - 6 * k) & 63) as usize];
            text.push(if k <= chunk.len() { digit as char } else { '=' });
        }
    }
    text.push('\n');
    text
}

/// Write bytes as one PEM block.
pub fn block(label: &str, der: &[u8]) -> String {
    format!(
        "-----BEGIN {label}-----\n{}-----END {label}-----\n",
        encode(der)
    )
}

/// Every PEM block in some text, in order; a block that is not base64 is left out.
pub fn blocks(text: &str) -> Vec<Block> {
    let mut found = Vec::new();
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        let label = line.trim().strip_prefix("-----BEGIN ");
        let Some(label) = label.and_then(|label| label.strip_suffix("-----")) else {
            continue;
        };
        let end = format!("-----END {label}-----");
        // Room for the whole text, so that the base64 of a key is never moved, and is wiped.
        let (mut headers, mut body) = (Vec::new(), String::with_capacity(text.len()));
        for line in lines.by_ref() {
            let line = line.trim();
            if line == end {
                break;
            }
            if line.contains(':') {
                headers.push(line.to_owned());
            } else {
                body.push_str(line);
            }
        }
        let der = decode(&body);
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
        assert_eq!(
            encode(&[0; 48]).lines().map(str::len).collect::<Vec<_>>(),
            [64]
        );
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
