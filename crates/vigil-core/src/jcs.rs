//! Deterministic JSON Canonicalization Scheme (RFC 8785 / JCS) serializer.
//!
//! Implements:
//! - Lexicographic object-key sorting by UTF-16 code units (RFC 8785 Section 3.2.3).
//! - Minimal RFC 8785 string escaping with raw UTF-8 output for non-control characters.
//! - ECMA-262 / RFC 8785 Section 3.2.2.3 number serialization (including `-0.0` -> `0`).
//! - Zero insignificant whitespace.

use std::fmt::Write as _;

use serde::Serialize;
use serde_json::{Number, Value};

/// Errors produced while canonicalizing JSON values according to RFC 8785.
#[derive(Debug, thiserror::Error)]
pub enum JcsError {
    /// Failed to convert a Rust value into an intermediate `serde_json::Value`.
    #[error("failed to serialize value for JCS canonicalization: {0}")]
    Serialization(#[from] serde_json::Error),

    /// Encountered a non-finite floating-point value (`NaN` or `Infinity`), which is forbidden in JSON/JCS.
    #[error("non-finite floating-point numbers cannot be represented in RFC 8785 JCS")]
    NonFiniteNumber,
}

/// Serialize any `Serialize` value into its deterministic RFC 8785 JCS canonical JSON string.
///
/// # Errors
///
/// Returns `JcsError::Serialization` if `serde_json` cannot convert `value`, or
/// `JcsError::NonFiniteNumber` if any numeric field is non-finite.
pub fn to_canonical_string<T: Serialize>(value: &T) -> Result<String, JcsError> {
    let json_val = serde_json::to_value(value)?;
    canonicalize_value(&json_val)
}

/// Serialize any `Serialize` value into its deterministic RFC 8785 JCS UTF-8 bytes.
///
/// # Errors
///
/// Returns `JcsError::Serialization` if `serde_json` cannot convert `value`, or
/// `JcsError::NonFiniteNumber` if any numeric field is non-finite.
pub fn to_canonical_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, JcsError> {
    to_canonical_string(value).map(String::into_bytes)
}

/// Parse an arbitrary JSON string and return its RFC 8785 JCS canonical form.
///
/// # Errors
///
/// Returns `JcsError::Serialization` if `input` is not valid JSON, or
/// `JcsError::NonFiniteNumber` if any numeric value cannot be represented in JCS.
pub fn canonicalize_json_str(input: &str) -> Result<String, JcsError> {
    let value: Value = serde_json::from_str(input)?;
    canonicalize_value(&value)
}

/// Canonicalize an already-parsed `serde_json::Value` according to RFC 8785.
///
/// # Errors
///
/// Returns `JcsError::NonFiniteNumber` if a floating-point value is `NaN` or infinite.
pub fn canonicalize_value(value: &Value) -> Result<String, JcsError> {
    let mut out = String::new();
    write_value(value, &mut out)?;
    Ok(out)
}

fn write_value(value: &Value, out: &mut String) -> Result<(), JcsError> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(num) => write_number(num, out)?,
        Value::String(s) => write_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_value(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            // RFC 8785 Section 3.2.3: sort property names by UTF-16 code units.
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));

            out.push('{');
            for (idx, (key, val)) in entries.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_string(key, out);
                out.push(':');
                write_value(val, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_number(num: &Number, out: &mut String) -> Result<(), JcsError> {
    if let Some(u) = num.as_u64() {
        let _ = write!(out, "{u}");
        return Ok(());
    }
    if let Some(i) = num.as_i64() {
        let _ = write!(out, "{i}");
        return Ok(());
    }
    if let Some(f) = num.as_f64() {
        return write_es6_f64(f, out);
    }
    Err(JcsError::NonFiniteNumber)
}

/// Format an IEEE-754 `f64` per ECMA-262 Section 7.1.12.1 / RFC 8785 Section 3.2.2.3.
fn write_es6_f64(val: f64, out: &mut String) -> Result<(), JcsError> {
    if !val.is_finite() {
        return Err(JcsError::NonFiniteNumber);
    }
    if val == 0.0 {
        // Both +0.0 and -0.0 serialize as "0".
        out.push('0');
        return Ok(());
    }

    let negative = val.is_sign_negative();
    let abs = val.abs();
    if negative {
        out.push('-');
    }

    // Rust's `{:e}` formats finite floats with the shortest exact decimal significand
    // (same shortest-representation guarantee as ES6 Number::toString).
    let sci = format!("{abs:e}");
    let (mantissa, exp_str) = sci.split_once('e').ok_or(JcsError::NonFiniteNumber)?;
    let exp10: i32 = exp_str.parse().map_err(|_| JcsError::NonFiniteNumber)?;

    // Strip decimal point to extract significant digits `s` of length `k`,
    // where value = 0.<digits> * 10^n (so n = exp10 + 1).
    let digits: String = mantissa.chars().filter(|&c| c != '.').collect();
    let k = i32::try_from(digits.len()).map_err(|_| JcsError::NonFiniteNumber)?;
    let n = exp10 + 1;

    if k <= n && n <= 21 {
        out.push_str(&digits);
        let trailing_zeros = usize::try_from(n - k).map_err(|_| JcsError::NonFiniteNumber)?;
        for _ in 0..trailing_zeros {
            out.push('0');
        }
    } else if 0 < n && n <= 21 {
        let split_at = usize::try_from(n).map_err(|_| JcsError::NonFiniteNumber)?;
        out.push_str(&digits[..split_at]);
        out.push('.');
        out.push_str(&digits[split_at..]);
    } else if -6 < n && n <= 0 {
        out.push_str("0.");
        let leading_zeros = usize::try_from(-n).map_err(|_| JcsError::NonFiniteNumber)?;
        for _ in 0..leading_zeros {
            out.push('0');
        }
        out.push_str(&digits);
    } else if k == 1 {
        out.push_str(&digits);
        write_exponent(n - 1, out);
    } else {
        out.push_str(&digits[..1]);
        out.push('.');
        out.push_str(&digits[1..]);
        write_exponent(n - 1, out);
    }

    Ok(())
}

fn write_exponent(exp: i32, out: &mut String) {
    out.push('e');
    if exp >= 0 {
        out.push('+');
        let _ = write!(out, "{exp}");
    } else {
        let _ = write!(out, "{exp}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rfc8785_key_sorting_utf16() {
        // RFC 8785 Section 3.2.3 sorting test vector:
        // U+1F600 (UTF-16 surrogate pair D83D DE00) MUST sort BEFORE U+FB33 (FB33).
        let input = r#"{
            "\u20ac": "Euro Sign",
            "\r": "Carriage Return",
            "\ufb33": "Hebrew Letter Dalet With Dagesh",
            "1": "One",
            "\u0080": "Control",
            "\ud83d\ude00": "Emoji: Grinning Face",
            "\u00f6": "Latin Small Letter O With Diaeresis"
        }"#;

        let canonical = canonicalize_json_str(input).expect("canonicalize UTF-16 sorting vector");
        let expected = "{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\u{0080}\":\"Control\",\"\u{00f6}\":\"Latin Small Letter O With Diaeresis\",\"\u{20ac}\":\"Euro Sign\",\"\u{1f600}\":\"Emoji: Grinning Face\",\"\u{fb33}\":\"Hebrew Letter Dalet With Dagesh\"}";
        assert_eq!(canonical, expected);
    }

    #[test]
    #[allow(clippy::excessive_precision)]
    fn rfc8785_number_formatting_vectors() {
        // RFC 8785 Appendix B / Section 3.2.2.3 representative vectors.
        let cases = [
            (0.0_f64, "0"),
            (-0.0_f64, "0"),
            (1.0_f64, "1"),
            (4.50_f64, "4.5"),
            (0.88_f64, "0.88"),
            (100.0_f64, "100"),
            (1e-6_f64, "0.000001"),
            (1e-7_f64, "1e-7"),
            (1e20_f64, "100000000000000000000"),
            (1e21_f64, "1e+21"),
            (1e30_f64, "1e+30"),
            (333_333_333.333_333_29_f64, "333333333.3333333"),
            (1e-27_f64, "1e-27"),
            (-1e-6_f64, "-0.000001"),
            (-1e-7_f64, "-1e-7"),
        ];

        for (val, expected) in cases {
            let mut out = String::new();
            write_es6_f64(val, &mut out).expect("format finite float");
            assert_eq!(out, expected, "mismatch for float {val:?}");
        }
    }

    #[test]
    fn non_finite_floats_rejected() {
        let mut out = String::new();
        assert!(matches!(
            write_es6_f64(f64::NAN, &mut out),
            Err(JcsError::NonFiniteNumber)
        ));
        assert!(matches!(
            write_es6_f64(f64::INFINITY, &mut out),
            Err(JcsError::NonFiniteNumber)
        ));
        assert!(matches!(
            write_es6_f64(f64::NEG_INFINITY, &mut out),
            Err(JcsError::NonFiniteNumber)
        ));
    }

    #[test]
    fn string_escaping_follows_rfc8785() {
        let val = json!({
            "controls": "\u{0000}\u{0008}\u{0009}\u{000a}\u{000c}\u{000d}\u{001f}",
            "slash_and_quotes": "/\"\\",
            "unicode": "café 日本語"
        });
        let canonical = canonicalize_value(&val).expect("canonicalize strings");
        assert_eq!(
            canonical,
            r#"{"controls":"\u0000\b\t\n\f\r\u001f","slash_and_quotes":"/\"\\","unicode":"café 日本語"}"#
        );
    }

    #[test]
    fn deterministic_round_trip_is_idempotent() {
        let raw_a = r#"{
            "z": [true, false, null, { "b": 2, "a": 1 }],
            "a": { "nested": 4.50, "zero": -0.0 }
        }"#;
        let raw_b = r#"{"a":{"zero":0,"nested":4.5},"z":[true,false,null,{"a":1,"b":2}]}"#;

        let canon_a = canonicalize_json_str(raw_a).expect("canon a");
        let canon_b = canonicalize_json_str(raw_b).expect("canon b");
        assert_eq!(canon_a, canon_b);

        // Round-trip canonicalization must produce byte-identical output.
        let round_trip = canonicalize_json_str(&canon_a).expect("round-trip");
        assert_eq!(canon_a, round_trip);
    }
}
