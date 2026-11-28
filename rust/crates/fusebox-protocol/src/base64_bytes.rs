//! Serde adapter reproducing Go `encoding/json`'s `[]byte` wire format.
//!
//! Go encodes `[]byte` as a standard (padded, `+/` alphabet) base64 string and a `nil`
//! slice as `null`. When decoding, Go accepts `null` (yielding an empty slice) and ignores
//! `\r`/`\n` inside the base64 text. Use with `#[serde(with = "base64_bytes")]`.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serializer};

pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&STANDARD.encode(bytes))
}

pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
    match Option::<std::borrow::Cow<'de, str>>::deserialize(d)? {
        None => Ok(Vec::new()),
        Some(s) => decode(&s).map_err(D::Error::custom),
    }
}

pub fn encode(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

pub fn decode(s: &str) -> Result<Vec<u8>, base64::DecodeError> {
    if s.contains(['\r', '\n']) {
        let cleaned: String = s.chars().filter(|c| *c != '\r' && *c != '\n').collect();
        STANDARD.decode(cleaned)
    } else {
        STANDARD.decode(s)
    }
}

#[cfg(test)]
mod tests {
    use serde::{Deserialize, Serialize};

    #[derive(Serialize, Deserialize, Debug, PartialEq)]
    struct Wrap {
        #[serde(with = "super", default)]
        data: Vec<u8>,
    }

    #[test]
    fn go_wire_vectors() {
        // Vectors produced by Go: json.Marshal(struct{Data []byte `json:"data"`}{...}).
        let cases: &[(&[u8], &str)] = &[
            (b"", r#"{"data":""}"#),
            (b"f", r#"{"data":"Zg=="}"#),
            (b"fo", r#"{"data":"Zm8="}"#),
            (b"foo", r#"{"data":"Zm9v"}"#),
            (b"Hello world\n", r#"{"data":"SGVsbG8gd29ybGQK"}"#),
            (&[0xff, 0xfe, 0x00, 0x3e, 0x3f], r#"{"data":"//4APj8="}"#),
        ];
        for (raw, json) in cases {
            let w = Wrap { data: raw.to_vec() };
            assert_eq!(serde_json::to_string(&w).unwrap(), *json);
            assert_eq!(serde_json::from_str::<Wrap>(json).unwrap(), w);
        }
    }

    #[test]
    fn go_nil_slice_and_missing_field_decode_empty() {
        assert!(serde_json::from_str::<Wrap>(r#"{"data":null}"#)
            .unwrap()
            .data
            .is_empty());
        assert!(serde_json::from_str::<Wrap>("{}").unwrap().data.is_empty());
    }

    #[test]
    fn go_tolerates_embedded_newlines() {
        let w: Wrap = serde_json::from_str(r#"{"data":"SGVs\r\nbG8="}"#).unwrap();
        assert_eq!(w.data, b"Hello");
    }

    #[test]
    fn rejects_non_base64() {
        assert!(serde_json::from_str::<Wrap>(r#"{"data":"not base64!"}"#).is_err());
        // Go requires padding (StdEncoding), so unpadded input is rejected too.
        assert!(serde_json::from_str::<Wrap>(r#"{"data":"Zg"}"#).is_err());
    }
}
