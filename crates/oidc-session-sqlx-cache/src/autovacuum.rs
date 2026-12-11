//! Optional per-table autovacuum tuning for the PostgreSQL cache table.
//!
//! The cache table is high-churn (inserts, single-use `take_code_verifier`,
//! `extend_auth_session`, batched deletes of expired rows), so dead tuples can
//! pile up before PostgreSQL's default autovacuum trigger (20 % of the table
//! plus 50 rows) fires.  [`PostgresAutovacuum`] lets an application set the
//! per-table storage parameters that make autovacuum run sooner;
//! [`SqlAuthCache::init_schema`](crate::SqlAuthCache::init_schema) applies them
//! with `ALTER TABLE ... SET (...)`.
//!
//! The parameter names, types and ranges below were checked against
//! PostgreSQL 18 (`ALTER TABLE ... SET` rejects values outside them).

use oidc_session_core::errors::Error;

/// Largest value PostgreSQL accepts for the integer thresholds (`i32::MAX`).
const MAX_THRESHOLD: u32 = i32::MAX as u32;

/// Largest value PostgreSQL accepts for the scale factors and the cost delay.
const MAX_PER_TABLE_FLOAT: f64 = 100.0;

/// Per-table autovacuum storage parameters for the PostgreSQL cache table.
///
/// Every field is optional: a `None` leaves that parameter at the server
/// default (or at whatever the table already has).  It only has an effect on
/// PostgreSQL; MySQL and SQLite ignore it.
///
/// The struct is `#[non_exhaustive]`: build it with
/// [`PostgresAutovacuum::aggressive`] or [`Default::default`] and assign the
/// fields you want.
///
/// ```rust
/// use oidc_session_sqlx_cache::PostgresAutovacuum;
///
/// let mut autovacuum = PostgresAutovacuum::default();
/// autovacuum.vacuum_scale_factor = Some(0.02);
/// autovacuum.vacuum_threshold = Some(100);
/// assert!(autovacuum.validate().is_ok());
/// ```
#[derive(Clone, Debug, Default, PartialEq)]
#[non_exhaustive]
pub struct PostgresAutovacuum {
    /// `autovacuum_vacuum_threshold`: minimum number of dead tuples before a
    /// vacuum is considered. `0..=2147483647`. Server default: `50`.
    pub vacuum_threshold: Option<u32>,

    /// `autovacuum_vacuum_scale_factor`: fraction of the table that must be
    /// dead before a vacuum is considered. `0.0..=100.0`. Server default:
    /// `0.2` (20 %).
    pub vacuum_scale_factor: Option<f64>,

    /// `autovacuum_analyze_threshold`: minimum number of inserted, updated or
    /// deleted rows before an analyze is considered. `0..=2147483647`. Server
    /// default: `50`.
    pub analyze_threshold: Option<u32>,

    /// `autovacuum_analyze_scale_factor`: fraction of the table that must have
    /// changed before an analyze is considered. `0.0..=100.0`. Server default:
    /// `0.1` (10 %).
    pub analyze_scale_factor: Option<f64>,

    /// `autovacuum_vacuum_cost_delay`: how long (in milliseconds) autovacuum
    /// sleeps between I/O bursts on this table; lower is faster but uses more
    /// I/O. Fractions are allowed. `0.0..=100.0`. Server default: `2`.
    pub vacuum_cost_delay_ms: Option<f64>,
}

impl PostgresAutovacuum {
    /// The values this project ships in its Docker init script
    /// (`01_oidc_cache.sql`): vacuum and analyze after 1 % of the rows change
    /// (but not before 50), with a 2 ms cost delay.  A good starting point for
    /// a busy cache table.
    #[must_use]
    pub fn aggressive() -> Self {
        Self {
            vacuum_threshold: Some(50),
            vacuum_scale_factor: Some(0.01),
            analyze_threshold: Some(50),
            analyze_scale_factor: Some(0.01),
            vacuum_cost_delay_ms: Some(2.0),
        }
    }

    /// Checks every set value against the range PostgreSQL accepts.
    ///
    /// [`SqlAuthCache::new`](crate::SqlAuthCache::new) calls this, so an
    /// invalid value fails at construction instead of in the middle of
    /// `init_schema`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidConfiguration`] when a threshold is above
    /// `2147483647`, or a scale factor or the cost delay is `NaN`, infinite,
    /// negative or above `100`.
    pub fn validate(&self) -> Result<(), Error> {
        let thresholds = [
            ("vacuum_threshold", self.vacuum_threshold),
            ("analyze_threshold", self.analyze_threshold),
        ];
        for (name, value) in thresholds {
            if let Some(value) = value {
                if value > MAX_THRESHOLD {
                    return Err(Error::InvalidConfiguration(format!(
                        "PostgresAutovacuum.{name} {value} is above the maximum {MAX_THRESHOLD}"
                    )));
                }
            }
        }

        let floats = [
            ("vacuum_scale_factor", self.vacuum_scale_factor),
            ("analyze_scale_factor", self.analyze_scale_factor),
            ("vacuum_cost_delay_ms", self.vacuum_cost_delay_ms),
        ];
        for (name, value) in floats {
            if let Some(value) = value {
                // `contains` is false for NaN, so NaN is rejected too.
                if !(0.0..=MAX_PER_TABLE_FLOAT).contains(&value) {
                    return Err(Error::InvalidConfiguration(format!(
                        "PostgresAutovacuum.{name} {value} must be between 0 and {MAX_PER_TABLE_FLOAT}"
                    )));
                }
            }
        }

        Ok(())
    }

    /// The `ALTER TABLE <table> SET (...)` statement that applies the set
    /// fields, or `None` when no field is set.
    ///
    /// `table` is interpolated as-is: pass a name that already passed
    /// `SqlCacheConfig::table_name` validation.  The values are numbers
    /// validated by [`validate`](Self::validate); call it first.
    #[must_use]
    pub fn alter_table_sql(&self, table: &str) -> Option<String> {
        let mut parameters: Vec<String> = Vec::new();
        if let Some(value) = self.vacuum_threshold {
            parameters.push(format!("autovacuum_vacuum_threshold = {value}"));
        }
        if let Some(value) = self.vacuum_scale_factor {
            parameters.push(format!("autovacuum_vacuum_scale_factor = {value}"));
        }
        if let Some(value) = self.analyze_threshold {
            parameters.push(format!("autovacuum_analyze_threshold = {value}"));
        }
        if let Some(value) = self.analyze_scale_factor {
            parameters.push(format!("autovacuum_analyze_scale_factor = {value}"));
        }
        if let Some(value) = self.vacuum_cost_delay_ms {
            parameters.push(format!("autovacuum_vacuum_cost_delay = {value}"));
        }

        if parameters.is_empty() {
            return None;
        }
        Some(format!(
            "ALTER TABLE {table} SET ({})",
            parameters.join(", ")
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn invalid(autovacuum: &PostgresAutovacuum) -> bool {
        matches!(autovacuum.validate(), Err(Error::InvalidConfiguration(_)))
    }

    #[test]
    fn default_sets_nothing_and_is_valid() {
        let autovacuum = PostgresAutovacuum::default();
        assert!(autovacuum.validate().is_ok());
        assert_eq!(autovacuum.alter_table_sql("oidc_cache"), None);
    }

    #[test]
    fn aggressive_matches_the_documented_values() {
        let autovacuum = PostgresAutovacuum::aggressive();
        assert!(autovacuum.validate().is_ok());
        assert_eq!(
            autovacuum.alter_table_sql("oidc_cache").as_deref(),
            Some(
                "ALTER TABLE oidc_cache SET (\
                 autovacuum_vacuum_threshold = 50, \
                 autovacuum_vacuum_scale_factor = 0.01, \
                 autovacuum_analyze_threshold = 50, \
                 autovacuum_analyze_scale_factor = 0.01, \
                 autovacuum_vacuum_cost_delay = 2)"
            )
        );
    }

    #[test]
    fn only_the_set_fields_are_emitted() {
        let autovacuum = PostgresAutovacuum {
            vacuum_scale_factor: Some(0.05),
            vacuum_cost_delay_ms: Some(0.5),
            ..Default::default()
        };
        assert_eq!(
            autovacuum.alter_table_sql("auth.oidc_cache").as_deref(),
            Some(
                "ALTER TABLE auth.oidc_cache SET (\
                 autovacuum_vacuum_scale_factor = 0.05, \
                 autovacuum_vacuum_cost_delay = 0.5)"
            )
        );
    }

    #[test]
    fn numbers_never_use_exponent_or_special_notation() {
        let autovacuum = PostgresAutovacuum {
            vacuum_scale_factor: Some(1e-7),
            analyze_scale_factor: Some(100.0),
            vacuum_threshold: Some(i32::MAX as u32),
            ..Default::default()
        };
        let sql = autovacuum.alter_table_sql("t").expect("fields are set");
        assert!(sql.contains("autovacuum_vacuum_scale_factor = 0.0000001"));
        assert!(sql.contains("autovacuum_analyze_scale_factor = 100)"));
        assert!(sql.contains("autovacuum_vacuum_threshold = 2147483647,"));
        assert!(!sql.contains("e-") && !sql.contains("e+"), "{sql}");
        assert!(!sql.to_lowercase().contains("nan"));
        assert!(!sql.contains("inf"));
    }

    #[test]
    fn boundary_values_are_accepted() {
        let autovacuum = PostgresAutovacuum {
            vacuum_threshold: Some(0),
            analyze_threshold: Some(i32::MAX as u32),
            vacuum_scale_factor: Some(0.0),
            analyze_scale_factor: Some(100.0),
            vacuum_cost_delay_ms: Some(100.0),
        };
        assert!(autovacuum.validate().is_ok());
    }

    #[test]
    fn thresholds_above_i32_max_are_rejected() {
        assert!(invalid(&PostgresAutovacuum {
            vacuum_threshold: Some(i32::MAX as u32 + 1),
            ..Default::default()
        }));
        assert!(invalid(&PostgresAutovacuum {
            analyze_threshold: Some(u32::MAX),
            ..Default::default()
        }));
    }

    #[test]
    fn bad_floats_are_rejected() {
        for bad in [-0.1, 100.1, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let vacuum = PostgresAutovacuum {
                vacuum_scale_factor: Some(bad),
                ..Default::default()
            };
            assert!(invalid(&vacuum), "vacuum_scale_factor {bad}");

            let analyze = PostgresAutovacuum {
                analyze_scale_factor: Some(bad),
                ..Default::default()
            };
            assert!(invalid(&analyze), "analyze_scale_factor {bad}");

            let delay = PostgresAutovacuum {
                vacuum_cost_delay_ms: Some(bad),
                ..Default::default()
            };
            assert!(invalid(&delay), "vacuum_cost_delay_ms {bad}");
        }
    }

    #[test]
    fn the_error_names_the_field() {
        let autovacuum = PostgresAutovacuum {
            analyze_scale_factor: Some(101.0),
            ..Default::default()
        };
        let Err(Error::InvalidConfiguration(message)) = autovacuum.validate() else {
            panic!("expected InvalidConfiguration");
        };
        assert!(message.contains("analyze_scale_factor"), "{message}");
    }
}
