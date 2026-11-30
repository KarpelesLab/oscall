//! Clocks and sleeping.

/// A point in calendar time: seconds and nanoseconds since the Unix epoch
/// (1970-01-01 00:00:00 UTC), which `secs` may precede.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp {
    /// Whole seconds since the epoch; negative before it.
    pub secs: i64,
    /// Nanoseconds after `secs`, always below 1,000,000,000.
    pub nanos: u32,
}
