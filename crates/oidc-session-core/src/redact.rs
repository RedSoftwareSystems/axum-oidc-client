//! Helpers for `Debug` impls that must not print secrets.
//!
//! Types that hold tokens or credentials implement `Debug` by hand and format
//! those fields with [`Redacted`] / [`redacted`], so `{:?}` in a log line
//! cannot leak them. Whether a value is present is still shown.

use std::fmt;

/// Debug-prints as `[redacted]`.
pub struct Redacted;

impl fmt::Debug for Redacted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

/// Debug-prints an optional secret as `Some([redacted])` or `None`.
pub fn redacted<T>(value: &Option<T>) -> Option<Redacted> {
    value.as_ref().map(|_| Redacted)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_present_secret_is_hidden_and_an_absent_one_is_shown_as_none() {
        assert_eq!(
            format!("{:?}", redacted(&Some("hunter2".to_string()))),
            "Some([redacted])"
        );
        assert_eq!(format!("{:?}", redacted::<String>(&None)), "None");
        assert_eq!(format!("{:?}", Redacted), "[redacted]");
    }
}
