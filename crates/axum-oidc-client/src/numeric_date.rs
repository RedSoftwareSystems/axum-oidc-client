//! Deserialisation of JWT `NumericDate` claims (RFC 7519 §2).
//!
//! RFC 7519 defines `exp`, `iat`, `nbf` and `auth_time` as NumericDate: seconds
//! since the Unix epoch, which may be non-integer. These helpers accept any
//! JSON number and floor it, while rejecting strings and out-of-range values.
//!
//! Each helper is compiled only for the feature that uses it: the ID token
//! check (`authentication`) uses `i64`, while `OidcClaims` (`jwt`) uses `u64`.

use std::fmt;

use serde::de::{self, Deserializer, Visitor};

/// Deserialise a NumericDate into `i64`, flooring a floating-point value.
#[cfg(feature = "authentication")]
pub(crate) fn deserialize_i64<'de, D>(deserializer: D) -> Result<i64, D::Error>
where
    D: Deserializer<'de>,
{
    struct NumericDate;

    impl Visitor<'_> for NumericDate {
        type Value = i64;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a NumericDate (integer or floating-point seconds since the epoch)")
        }

        fn visit_i64<E: de::Error>(self, value: i64) -> Result<i64, E> {
            Ok(value)
        }

        fn visit_u64<E: de::Error>(self, value: u64) -> Result<i64, E> {
            i64::try_from(value).map_err(|_| E::custom("NumericDate out of range"))
        }

        fn visit_f64<E: de::Error>(self, value: f64) -> Result<i64, E> {
            if value.is_finite() && value >= i64::MIN as f64 && value < i64::MAX as f64 {
                Ok(value.floor() as i64)
            } else {
                Err(E::custom("NumericDate out of range"))
            }
        }
    }

    deserializer.deserialize_any(NumericDate)
}

/// Deserialise a NumericDate into `u64`, flooring a floating-point value.
#[cfg(feature = "jwt")]
pub(crate) fn deserialize_u64<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: Deserializer<'de>,
{
    struct NumericDate;

    impl Visitor<'_> for NumericDate {
        type Value = u64;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a NumericDate (integer or floating-point seconds since the epoch)")
        }

        fn visit_u64<E: de::Error>(self, value: u64) -> Result<u64, E> {
            Ok(value)
        }

        fn visit_i64<E: de::Error>(self, value: i64) -> Result<u64, E> {
            u64::try_from(value).map_err(|_| E::custom("NumericDate must not be negative"))
        }

        fn visit_f64<E: de::Error>(self, value: f64) -> Result<u64, E> {
            if value.is_finite() && value >= 0.0 && value < u64::MAX as f64 {
                Ok(value.floor() as u64)
            } else {
                Err(E::custom("NumericDate out of range"))
            }
        }
    }

    deserializer.deserialize_any(NumericDate)
}

/// Deserialise an optional NumericDate into `Option<u64>`.
#[cfg(feature = "jwt")]
pub(crate) fn deserialize_opt_u64<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: Deserializer<'de>,
{
    struct OptionalNumericDate;

    impl<'de> Visitor<'de> for OptionalNumericDate {
        type Value = Option<u64>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str(
                "null or a NumericDate (integer or floating-point seconds since the epoch)",
            )
        }

        fn visit_none<E: de::Error>(self) -> Result<Option<u64>, E> {
            Ok(None)
        }

        fn visit_unit<E: de::Error>(self) -> Result<Option<u64>, E> {
            Ok(None)
        }

        fn visit_some<D>(self, deserializer: D) -> Result<Option<u64>, D::Error>
        where
            D: Deserializer<'de>,
        {
            deserialize_u64(deserializer).map(Some)
        }
    }

    deserializer.deserialize_option(OptionalNumericDate)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "authentication")]
    #[derive(serde::Deserialize)]
    struct I64 {
        #[serde(deserialize_with = "deserialize_i64")]
        value: i64,
    }

    #[cfg(feature = "jwt")]
    #[derive(serde::Deserialize)]
    struct U64 {
        #[serde(deserialize_with = "deserialize_u64")]
        value: u64,
    }

    #[cfg(feature = "jwt")]
    #[derive(serde::Deserialize)]
    struct OptU64 {
        #[serde(default, deserialize_with = "deserialize_opt_u64")]
        value: Option<u64>,
    }

    #[cfg(feature = "authentication")]
    #[test]
    fn i64_integers_are_accepted() {
        assert_eq!(
            serde_json::from_str::<I64>(r#"{"value":1700000000}"#)
                .unwrap()
                .value,
            1_700_000_000
        );
    }

    #[cfg(feature = "authentication")]
    #[test]
    fn i64_floats_are_floored() {
        assert_eq!(
            serde_json::from_str::<I64>(r#"{"value":1700000000.9}"#)
                .unwrap()
                .value,
            1_700_000_000
        );
    }

    #[cfg(feature = "authentication")]
    #[test]
    fn i64_strings_are_rejected() {
        assert!(serde_json::from_str::<I64>(r#"{"value":"1700000000"}"#).is_err());
    }

    #[cfg(feature = "authentication")]
    #[test]
    fn i64_out_of_range_values_are_rejected() {
        assert!(serde_json::from_str::<I64>(r#"{"value":1e300}"#).is_err());
    }

    #[cfg(feature = "jwt")]
    #[test]
    fn u64_integers_are_accepted() {
        assert_eq!(
            serde_json::from_str::<U64>(r#"{"value":1700000000}"#)
                .unwrap()
                .value,
            1_700_000_000
        );
    }

    #[cfg(feature = "jwt")]
    #[test]
    fn u64_floats_are_floored() {
        assert_eq!(
            serde_json::from_str::<U64>(r#"{"value":1700000000.9}"#)
                .unwrap()
                .value,
            1_700_000_000
        );
    }

    #[cfg(feature = "jwt")]
    #[test]
    fn u64_strings_are_rejected() {
        assert!(serde_json::from_str::<U64>(r#"{"value":"1700000000"}"#).is_err());
    }

    #[cfg(feature = "jwt")]
    #[test]
    fn u64_negative_values_are_rejected() {
        assert!(serde_json::from_str::<U64>(r#"{"value":-1}"#).is_err());
        assert!(serde_json::from_str::<U64>(r#"{"value":-1.5}"#).is_err());
    }

    #[cfg(feature = "jwt")]
    #[test]
    fn u64_out_of_range_values_are_rejected() {
        assert!(serde_json::from_str::<U64>(r#"{"value":1e300}"#).is_err());
    }

    #[cfg(feature = "jwt")]
    #[test]
    fn optional_values_accept_null_and_numbers() {
        assert_eq!(
            serde_json::from_str::<OptU64>(r#"{"value":null}"#)
                .unwrap()
                .value,
            None
        );
        assert_eq!(
            serde_json::from_str::<OptU64>(r#"{"value":1700000000.5}"#)
                .unwrap()
                .value,
            Some(1_700_000_000)
        );
        assert_eq!(serde_json::from_str::<OptU64>(r#"{}"#).unwrap().value, None);
        assert!(serde_json::from_str::<OptU64>(r#"{"value":"x"}"#).is_err());
    }
}
