//! Canonical rule metadata shared by the runtime validator and the
//! build-time code generator.
//!
//! This module is the single source of truth for `buf.validate` rule
//! identifiers, violation message text, and rule-combination tables that
//! both validation engines must agree on byte-for-byte. The runtime crate
//! (`prost-protovalidate`) consumes it while compiling evaluators; the build
//! crate (`prost-protovalidate-build`) consumes it while emitting generated
//! validators, embedding the results as literals.
//!
//! Message text tracks the upstream protovalidate conformance corpus and may
//! change in minor releases; it is not a stability surface of its own.

/// Render items the way CEL `%s` renders a list: `[a, b]`, elements
/// unquoted and in source order.
fn list<T: std::fmt::Display>(items: impl IntoIterator<Item = T>) -> String {
    let items: Vec<String> = items.into_iter().map(|item| item.to_string()).collect();
    format!("[{}]", items.join(", "))
}

/// Metadata shared by all twelve proto numeric types
/// (`int32`…`sfixed64`, `float`, `double`).
pub mod numeric {
    use std::cmp::Ordering;
    use std::fmt::Display;

    /// The violation message for `float.finite` / `double.finite`.
    pub const FINITE_MESSAGE: &str = "must be finite";

    /// Rule id for `const`, e.g. `int32.const`.
    #[must_use]
    pub fn const_id(prefix: &str) -> String {
        format!("{prefix}.const")
    }

    /// Rule id for `in`, e.g. `int32.in`.
    #[must_use]
    pub fn in_id(prefix: &str) -> String {
        format!("{prefix}.in")
    }

    /// Rule id for `not_in`, e.g. `int32.not_in`.
    #[must_use]
    pub fn not_in_id(prefix: &str) -> String {
        format!("{prefix}.not_in")
    }

    /// Rule id for `finite`, e.g. `float.finite`.
    #[must_use]
    pub fn finite_id(prefix: &str) -> String {
        format!("{prefix}.finite")
    }

    /// A numeric rule value as the messages render it: the type's own
    /// `Display`, with infinities written as CEL writes them (`Infinity`,
    /// `-Infinity`; Rust writes `inf`).
    ///
    /// A `float` keeps its shortest form (`0.1`). The Go implementation
    /// widens it to `double` first and renders `0.10000000149011612`; the
    /// conformance corpus states no message with such a value.
    #[must_use]
    pub fn render<T: Display>(value: T) -> String {
        let text = value.to_string();
        match text.as_str() {
            "inf" => "Infinity".to_string(),
            "-inf" => "-Infinity".to_string(),
            _ => text,
        }
    }

    /// The violation message for `const`.
    #[must_use]
    pub fn const_message<T: Display>(want: T) -> String {
        format!("must equal {}", render(want))
    }

    /// The violation message for `<numeric>.in`.
    #[must_use]
    pub fn in_message<T: Display>(items: &[T]) -> String {
        format!("must be in list {}", super::list(items.iter().map(render)))
    }

    /// The violation message for `<numeric>.not_in`.
    #[must_use]
    pub fn not_in_message<T: Display>(items: &[T]) -> String {
        format!(
            "must not be in list {}",
            super::list(items.iter().map(render))
        )
    }

    /// How the `gt`/`gte` and `lt`/`lte` bounds combine.
    ///
    /// With both sides present the schema selects by the order of the
    /// bounds: upper not below lower is inclusive (value must satisfy both,
    /// message joins with "and"), upper below lower is exclusive (value
    /// must satisfy either, message joins with "or"). [`range_rule`]
    /// selects the variant; evaluation applies the matching predicate
    /// through [`RangeKind::violated`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum RangeKind {
        /// `gt <= lt`: value must be `> gt` and `< lt`.
        GtLt,
        /// `gt > lt`: value must be `> gt` or `< lt`.
        GtLtExclusive,
        /// `gt <= lte`: value must be `> gt` and `<= lte`.
        GtLte,
        /// `gt > lte`: value must be `> gt` or `<= lte`.
        GtLteExclusive,
        /// `gte <= lt`: value must be `>= gte` and `< lt`.
        GteLt,
        /// `gte > lt`: value must be `>= gte` or `< lt`.
        GteLtExclusive,
        /// `gte <= lte`: value must be `>= gte` and `<= lte`.
        GteLte,
        /// `gte > lte`: value must be `>= gte` or `<= lte`.
        GteLteExclusive,
        /// Only `gt` is set.
        Gt,
        /// Only `gte` is set.
        Gte,
        /// Only `lt` is set.
        Lt,
        /// Only `lte` is set.
        Lte,
    }

    impl RangeKind {
        /// Whether `v` violates this range. `gt` carries the `gt`/`gte`
        /// bound, `lt` the `lt`/`lte` bound; a variant ignores bounds it
        /// does not use and reports no violation when a bound it needs is
        /// missing.
        ///
        /// The build-time code generator emits the token-level equivalent of
        /// this predicate; the parity suites pin the correspondence.
        #[must_use]
        pub fn violated<T: PartialOrd + Copy>(self, gt: Option<T>, lt: Option<T>, v: T) -> bool {
            match self {
                Self::Gt => gt.is_some_and(|g| v <= g),
                Self::Gte => gt.is_some_and(|g| v < g),
                Self::Lt => lt.is_some_and(|l| v >= l),
                Self::Lte => lt.is_some_and(|l| v > l),
                Self::GtLt => gt.zip(lt).is_some_and(|(g, l)| v <= g || v >= l),
                Self::GtLtExclusive => gt.zip(lt).is_some_and(|(g, l)| v >= l && v <= g),
                Self::GtLte => gt.zip(lt).is_some_and(|(g, l)| v <= g || v > l),
                Self::GtLteExclusive => gt.zip(lt).is_some_and(|(g, l)| v > l && v <= g),
                Self::GteLt => gt.zip(lt).is_some_and(|(g, l)| v < g || v >= l),
                Self::GteLtExclusive => gt.zip(lt).is_some_and(|(g, l)| v >= l && v < g),
                Self::GteLte => gt.zip(lt).is_some_and(|(g, l)| v < g || v > l),
                Self::GteLteExclusive => gt.zip(lt).is_some_and(|(g, l)| v > l && v < g),
            }
        }
    }

    /// A fully resolved range rule: the combination variant plus the exact
    /// identifier, rule path, and message text both engines must emit.
    #[derive(Debug, Clone)]
    pub struct RangeRule {
        /// Selected bound combination.
        pub kind: RangeKind,
        /// e.g. `int32.gte_lte` or `float.gt`.
        pub rule_id: String,
        /// For combined bounds, the `greater_than` side (`<prefix>.gt` /
        /// `<prefix>.gte`); equals `rule_id` for single bounds.
        pub rule_path: String,
        /// Human-readable violation message with the bounds rendered in.
        pub message: String,
    }

    /// Resolve the range rule for a set of bounds. `None` when no bound is
    /// set, and when two bounds have no order (one is NaN): the schema then
    /// applies neither the inclusive nor the exclusive rule.
    ///
    /// `fmt` renders a bound into the message; pass a formatter over the
    /// exact wire scalar (`f32` for `float` rules — widening to `f64` first
    /// changes the rendered digits).
    #[must_use]
    pub fn range_rule<T: PartialOrd + Copy>(
        prefix: &str,
        gt: Option<T>,
        gte: Option<T>,
        lt: Option<T>,
        lte: Option<T>,
        fmt: impl Fn(&T) -> String,
    ) -> Option<RangeRule> {
        let (g_label, g_desc, g_bound, g_is_eq) = match (&gt, &gte) {
            (Some(g), None) => ("gt", "greater than", Some(g), false),
            (None, Some(g)) => ("gte", "greater than or equal to", Some(g), true),
            _ => ("", "", None, false),
        };
        let (l_label, l_desc, l_bound, l_is_eq) = match (&lt, &lte) {
            (Some(l), None) => ("lt", "less than", Some(l), false),
            (None, Some(l)) => ("lte", "less than or equal to", Some(l), true),
            _ => ("", "", None, false),
        };

        match (g_bound, l_bound) {
            (Some(g), Some(l)) => {
                // As the schema's CEL: `lt >= gt` selects the inclusive
                // rule, `lt < gt` the exclusive one.
                let inclusive = l.partial_cmp(g)? != Ordering::Less;
                let kind = match (g_is_eq, l_is_eq, inclusive) {
                    (false, false, true) => RangeKind::GtLt,
                    (false, false, false) => RangeKind::GtLtExclusive,
                    (false, true, true) => RangeKind::GtLte,
                    (false, true, false) => RangeKind::GtLteExclusive,
                    (true, false, true) => RangeKind::GteLt,
                    (true, false, false) => RangeKind::GteLtExclusive,
                    (true, true, true) => RangeKind::GteLte,
                    (true, true, false) => RangeKind::GteLteExclusive,
                };
                let (suffix, joiner) = if inclusive {
                    ("", "and")
                } else {
                    ("_exclusive", "or")
                };
                Some(RangeRule {
                    kind,
                    rule_id: format!("{prefix}.{g_label}_{l_label}{suffix}"),
                    rule_path: format!("{prefix}.{g_label}"),
                    message: format!("must be {g_desc} {} {joiner} {l_desc} {}", fmt(g), fmt(l)),
                })
            }
            (Some(g), None) => Some(RangeRule {
                kind: if g_is_eq {
                    RangeKind::Gte
                } else {
                    RangeKind::Gt
                },
                rule_id: format!("{prefix}.{g_label}"),
                rule_path: format!("{prefix}.{g_label}"),
                message: format!("must be {g_desc} {}", fmt(g)),
            }),
            (None, Some(l)) => Some(RangeRule {
                kind: if l_is_eq {
                    RangeKind::Lte
                } else {
                    RangeKind::Lt
                },
                rule_id: format!("{prefix}.{l_label}"),
                rule_path: format!("{prefix}.{l_label}"),
                message: format!("must be {l_desc} {}", fmt(l)),
            }),
            (None, None) => None,
        }
    }

    #[cfg(test)]
    mod tests {
        use super::{RangeKind, const_message, in_message, not_in_message, range_rule, render};

        #[test]
        fn combined_bounds_select_inclusive_and_exclusive_variants() {
            let incl = range_rule("int32", Some(1), None, Some(10), None, i32::to_string)
                .expect("bounds set");
            assert_eq!(incl.kind, RangeKind::GtLt);
            assert_eq!(incl.rule_id, "int32.gt_lt");
            assert_eq!(incl.rule_path, "int32.gt");
            assert_eq!(incl.message, "must be greater than 1 and less than 10");

            let excl = range_rule("int32", Some(10), None, Some(1), None, i32::to_string)
                .expect("bounds set");
            assert_eq!(excl.kind, RangeKind::GtLtExclusive);
            assert_eq!(excl.rule_id, "int32.gt_lt_exclusive");
            assert_eq!(excl.message, "must be greater than 10 or less than 1");
        }

        #[test]
        fn gte_lte_equal_bounds_are_inclusive() {
            let rule = range_rule("uint32", None, Some(5u32), None, Some(5), u32::to_string)
                .expect("bounds set");
            assert_eq!(rule.kind, RangeKind::GteLte);
            assert_eq!(rule.rule_id, "uint32.gte_lte");
            assert_eq!(
                rule.message,
                "must be greater than or equal to 5 and less than or equal to 5"
            );
        }

        /// `validate.proto`: `rules.lt >= rules.gt` selects `gt_lt`, so
        /// equal bounds are inclusive for every pair of sides.
        #[test]
        fn equal_bounds_are_inclusive_for_strict_sides() {
            for (gt, gte, lt, lte, kind, id) in [
                (Some(5), None, Some(5), None, RangeKind::GtLt, "int32.gt_lt"),
                (
                    Some(5),
                    None,
                    None,
                    Some(5),
                    RangeKind::GtLte,
                    "int32.gt_lte",
                ),
                (
                    None,
                    Some(5),
                    Some(5),
                    None,
                    RangeKind::GteLt,
                    "int32.gte_lt",
                ),
            ] {
                let rule =
                    range_rule("int32", gt, gte, lt, lte, i32::to_string).expect("bounds set");
                assert_eq!(rule.kind, kind);
                assert_eq!(rule.rule_id, id);
            }
        }

        /// Neither `lt >= gt` nor `lt < gt` holds for a NaN bound.
        #[test]
        fn a_nan_bound_leaves_no_combined_rule() {
            let render = |v: &f64| render(v);
            assert!(range_rule("double", Some(f64::NAN), None, Some(5.0), None, render).is_none());
            assert!(range_rule("double", None, Some(5.0), None, Some(f64::NAN), render).is_none());
            let single =
                range_rule("double", Some(f64::NAN), None, None, None, render).expect("bound set");
            assert_eq!(single.rule_id, "double.gt");
        }

        #[test]
        fn single_bounds_use_their_own_id_as_rule_path() {
            let rule = range_rule("double", None, None, None, Some(1.5f64), f64::to_string)
                .expect("bound set");
            assert_eq!(rule.kind, RangeKind::Lte);
            assert_eq!(rule.rule_id, "double.lte");
            assert_eq!(rule.rule_path, "double.lte");
            assert_eq!(rule.message, "must be less than or equal to 1.5");
        }

        #[test]
        fn float_bounds_format_from_the_wire_scalar() {
            // 0.1f32 renders as "0.1"; widening to f64 first would render
            // the f64-widened value instead — the trap this API prevents.
            let rule = range_rule("float", Some(0.1f32), None, None, None, |v| render(v))
                .expect("bound set");
            assert_eq!(rule.message, "must be greater than 0.1");
        }

        #[test]
        fn infinities_render_as_cel_writes_them() {
            let rule = range_rule("double", None, None, Some(f64::INFINITY), None, |v| {
                render(v)
            })
            .expect("bound set");
            assert_eq!(rule.message, "must be less than Infinity");
            assert_eq!(const_message(f32::NEG_INFINITY), "must equal -Infinity");
            assert_eq!(
                in_message(&[f64::INFINITY, 1.5]),
                "must be in list [Infinity, 1.5]"
            );
            assert_eq!(not_in_message(&[7, 8]), "must not be in list [7, 8]");
        }

        #[test]
        fn violated_matches_bound_semantics() {
            assert!(RangeKind::Gt.violated(Some(5), None, 5));
            assert!(!RangeKind::Gt.violated(Some(5), None, 6));
            assert!(RangeKind::Gte.violated(Some(5), None, 4));
            assert!(!RangeKind::Gte.violated(Some(5), None, 5));
            assert!(RangeKind::Lt.violated(None, Some(5), 5));
            assert!(RangeKind::Lte.violated(None, Some(5), 6));

            // Inclusive 1..10 (gt/lt): 1 and 10 violate, 5 passes.
            assert!(RangeKind::GtLt.violated(Some(1), Some(10), 1));
            assert!(RangeKind::GtLt.violated(Some(1), Some(10), 10));
            assert!(!RangeKind::GtLt.violated(Some(1), Some(10), 5));

            // Exclusive gt 10 / lt 1: 5 violates, 0 and 11 pass.
            assert!(RangeKind::GtLtExclusive.violated(Some(10), Some(1), 5));
            assert!(!RangeKind::GtLtExclusive.violated(Some(10), Some(1), 0));
            assert!(!RangeKind::GtLtExclusive.violated(Some(10), Some(1), 11));

            // gte 0 / lte 1 inclusive.
            assert!(RangeKind::GteLte.violated(Some(0.0), Some(1.0), -0.5));
            assert!(RangeKind::GteLte.violated(Some(0.0), Some(1.0), 1.5));
            assert!(!RangeKind::GteLte.violated(Some(0.0), Some(1.0), 0.0));
        }
    }
}

/// Metadata for `google.protobuf.Duration` rules.
pub mod duration {
    use super::numeric;

    /// Rule id for `duration.const`.
    pub const CONST_ID: &str = "duration.const";
    /// Rule id for `duration.in`.
    pub const IN_ID: &str = "duration.in";
    /// Rule id for `duration.not_in`.
    pub const NOT_IN_ID: &str = "duration.not_in";

    /// Render a duration as CEL `%s` does: its seconds as a `double`, then
    /// `s` (`"3s"`, `"1.5s"`, `"-2s"`). Nanoseconds a `double` cannot hold
    /// beside the seconds are lost, as in the Go implementation.
    #[must_use]
    pub fn fmt(seconds: i64, nanos: i32) -> String {
        #[allow(clippy::cast_precision_loss)]
        let total = seconds as f64 + f64::from(nanos) / 1e9;
        format!("{total}s")
    }

    /// The violation message for `duration.const`.
    #[must_use]
    pub fn const_message(seconds: i64, nanos: i32) -> String {
        format!("must equal {}", fmt(seconds, nanos))
    }

    /// The violation message for `duration.in`.
    #[must_use]
    pub fn in_message(items: &[(i64, i32)]) -> String {
        format!("must be in list {}", list(items))
    }

    /// The violation message for `duration.not_in`.
    #[must_use]
    pub fn not_in_message(items: &[(i64, i32)]) -> String {
        format!("must not be in list {}", list(items))
    }

    fn list(items: &[(i64, i32)]) -> String {
        super::list(items.iter().map(|(s, n)| fmt(*s, *n)))
    }

    /// Resolve the range rule for `(seconds, nanos)` bounds.
    ///
    /// Duration ordering is lexicographic on the tuple (protobuf requires
    /// `seconds` and `nanos` to share a sign), so the shared
    /// [`numeric::RangeKind::violated`] predicate applies to the tuples
    /// directly.
    #[must_use]
    pub fn range_rule(
        gt: Option<(i64, i32)>,
        gte: Option<(i64, i32)>,
        lt: Option<(i64, i32)>,
        lte: Option<(i64, i32)>,
    ) -> Option<numeric::RangeRule> {
        numeric::range_rule("duration", gt, gte, lt, lte, |(s, n)| fmt(*s, *n))
    }

    #[cfg(test)]
    mod tests {
        use super::{fmt, in_message, range_rule};

        #[test]
        fn fmt_matches_go_style() {
            assert_eq!(fmt(3, 0), "3s");
            assert_eq!(fmt(1, 500_000_000), "1.5s");
            assert_eq!(fmt(-2, 0), "-2s");
            assert_eq!(fmt(0, -500_000_000), "-0.5s");
            assert_eq!(fmt(0, 1), "0.000000001s");
            assert_eq!(fmt(-1, -500_000_000), "-1.5s");
            // 1e8 + 1e-9 is 1e8 as a double.
            assert_eq!(fmt(100_000_000, 1), "100000000s");
        }

        #[test]
        fn range_messages_render_bounds_go_style() {
            let rule = range_rule(Some((0, 0)), None, Some((60, 0)), None).expect("bounds");
            assert_eq!(rule.rule_id, "duration.gt_lt");
            assert_eq!(rule.message, "must be greater than 0s and less than 60s");
        }

        #[test]
        fn list_messages_join_with_brackets() {
            assert_eq!(
                in_message(&[(1, 0), (2, 500_000_000)]),
                "must be in list [1s, 2.5s]"
            );
        }
    }
}

/// Metadata for `google.protobuf.Timestamp` rules.
pub mod timestamp {
    use super::numeric;

    /// Rule id for `timestamp.const`.
    pub const CONST_ID: &str = "timestamp.const";
    /// Rule id for `timestamp.lt_now`.
    pub const LT_NOW_ID: &str = "timestamp.lt_now";
    /// The violation message for `timestamp.lt_now`.
    pub const LT_NOW_MESSAGE: &str = "must be less than now";
    /// Rule id for `timestamp.gt_now`.
    pub const GT_NOW_ID: &str = "timestamp.gt_now";
    /// The violation message for `timestamp.gt_now`.
    pub const GT_NOW_MESSAGE: &str = "must be greater than now";
    /// Rule id for `timestamp.within`.
    pub const WITHIN_ID: &str = "timestamp.within";

    /// Render a timestamp as RFC 3339 in UTC with trailing fractional zeros
    /// trimmed (`"1970-01-01T00:00:07Z"`, `"1970-01-01T00:00:00.001Z"`), as
    /// CEL `%s` does.
    #[must_use]
    pub fn fmt(seconds: i64, nanos: i32) -> String {
        // `prost-types` pads the fraction to 3, 6 or 9 digits.
        let text = prost_types::Timestamp { seconds, nanos }.to_string();
        match text.strip_suffix('Z') {
            Some(time) if time.contains('.') => format!("{}Z", time.trim_end_matches('0')),
            _ => text,
        }
    }

    /// The violation message for `timestamp.const`.
    #[must_use]
    pub fn const_message(seconds: i64, nanos: i32) -> String {
        format!("must equal {}", fmt(seconds, nanos))
    }

    /// The violation message for `timestamp.within`; the argument is the
    /// allowed duration.
    #[must_use]
    pub fn within_message(seconds: i64, nanos: i32) -> String {
        format!(
            "must be within {} of now",
            super::duration::fmt(seconds, nanos)
        )
    }

    /// Resolve the range rule for `(seconds, nanos)` bounds. Timestamp
    /// ordering is lexicographic on the tuple, so
    /// [`numeric::RangeKind::violated`] applies to the tuples directly.
    #[must_use]
    pub fn range_rule(
        gt: Option<(i64, i32)>,
        gte: Option<(i64, i32)>,
        lt: Option<(i64, i32)>,
        lte: Option<(i64, i32)>,
    ) -> Option<numeric::RangeRule> {
        numeric::range_rule("timestamp", gt, gte, lt, lte, |(s, n)| fmt(*s, *n))
    }

    #[cfg(test)]
    mod tests {
        use super::{const_message, fmt, range_rule, within_message};

        #[test]
        fn fmt_is_rfc3339_utc_with_trimmed_fraction() {
            assert_eq!(fmt(0, 0), "1970-01-01T00:00:00Z");
            assert_eq!(fmt(7, 0), "1970-01-01T00:00:07Z");
            assert_eq!(fmt(0, 1_000_000), "1970-01-01T00:00:00.001Z");
            assert_eq!(fmt(0, 100_000_000), "1970-01-01T00:00:00.1Z");
            assert_eq!(fmt(0, 120_000), "1970-01-01T00:00:00.00012Z");
            assert_eq!(fmt(-1, 0), "1969-12-31T23:59:59Z");
            assert_eq!(fmt(951_782_400, 0), "2000-02-29T00:00:00Z");
            assert_eq!(
                fmt(1_672_531_199, 999_999_999),
                "2022-12-31T23:59:59.999999999Z"
            );
            assert_eq!(fmt(253_402_300_799, 0), "9999-12-31T23:59:59Z");
            assert_eq!(fmt(-62_135_596_800, 0), "0001-01-01T00:00:00Z");
        }

        #[test]
        fn messages_render_bounds() {
            let rule = range_rule(None, Some((100, 0)), None, Some((200, 0))).expect("bounds");
            assert_eq!(rule.rule_id, "timestamp.gte_lte");
            assert_eq!(rule.rule_path, "timestamp.gte");
            assert_eq!(
                rule.message,
                "must be greater than or equal to 1970-01-01T00:01:40Z \
                 and less than or equal to 1970-01-01T00:03:20Z"
            );

            assert_eq!(const_message(7, 0), "must equal 1970-01-01T00:00:07Z");
            assert_eq!(within_message(3600, 0), "must be within 3600s of now");
        }
    }
}

/// Metadata for string rules.
pub mod string {
    /// Rule id for `string.const`.
    pub const CONST_ID: &str = "string.const";
    /// Rule id for `string.len`.
    pub const LEN_ID: &str = "string.len";
    /// Rule id for `string.min_len`.
    pub const MIN_LEN_ID: &str = "string.min_len";
    /// Rule id for `string.max_len`.
    pub const MAX_LEN_ID: &str = "string.max_len";
    /// Rule id for `string.len_bytes`.
    pub const LEN_BYTES_ID: &str = "string.len_bytes";
    /// Rule id for `string.min_bytes`.
    pub const MIN_BYTES_ID: &str = "string.min_bytes";
    /// Rule id for `string.max_bytes`.
    pub const MAX_BYTES_ID: &str = "string.max_bytes";
    /// Rule id for `string.pattern`.
    pub const PATTERN_ID: &str = "string.pattern";
    /// Rule id for `string.prefix`.
    pub const PREFIX_ID: &str = "string.prefix";
    /// Rule id for `string.suffix`.
    pub const SUFFIX_ID: &str = "string.suffix";
    /// Rule id for `string.contains`.
    pub const CONTAINS_ID: &str = "string.contains";
    /// Rule id for `string.not_contains`.
    pub const NOT_CONTAINS_ID: &str = "string.not_contains";
    /// Rule id for `string.in`.
    pub const IN_ID: &str = "string.in";
    /// Rule id for `string.not_in`.
    pub const NOT_IN_ID: &str = "string.not_in";

    /// Rule path shared by both HTTP-header well-known checks.
    pub const WELL_KNOWN_REGEX_PATH: &str = "string.well_known_regex";
    /// Rule id for an invalid HTTP header name.
    pub const HEADER_NAME_ID: &str = "string.well_known_regex.header_name";
    /// Rule id for an empty HTTP header name.
    pub const HEADER_NAME_EMPTY_ID: &str = "string.well_known_regex.header_name_empty";
    /// Rule id for an invalid HTTP header value (no empty variant exists).
    pub const HEADER_VALUE_ID: &str = "string.well_known_regex.header_value";
    /// The violation message for an invalid HTTP header name.
    pub const HEADER_NAME_MESSAGE: &str = "must be a valid HTTP header name";
    /// The violation message for an empty HTTP header name.
    pub const HEADER_NAME_EMPTY_MESSAGE: &str =
        "value is empty, which is not a valid HTTP header name";
    /// The violation message for an invalid HTTP header value.
    pub const HEADER_VALUE_MESSAGE: &str = "must be a valid HTTP header value";

    /// The violation message for `string.const`.
    #[must_use]
    pub fn const_message(want: &str) -> String {
        format!("must equal `{want}`")
    }

    /// The violation message for `string.len`.
    #[must_use]
    pub fn len_message(len: u64) -> String {
        format!("must be {len} characters")
    }

    /// The violation message for `string.min_len`.
    #[must_use]
    pub fn min_len_message(min: u64) -> String {
        format!("must be at least {min} characters")
    }

    /// The violation message for `string.max_len`.
    #[must_use]
    pub fn max_len_message(max: u64) -> String {
        format!("must be at most {max} characters")
    }

    /// The violation message for `string.len_bytes`.
    #[must_use]
    pub fn len_bytes_message(len: u64) -> String {
        format!("must be {len} bytes")
    }

    /// The violation message for `string.min_bytes`.
    #[must_use]
    pub fn min_bytes_message(min: u64) -> String {
        format!("must be at least {min} bytes")
    }

    /// The violation message for `string.max_bytes`.
    #[must_use]
    pub fn max_bytes_message(max: u64) -> String {
        format!("must be at most {max} bytes")
    }

    /// The violation message for `string.pattern`.
    #[must_use]
    pub fn pattern_message(pattern: &str) -> String {
        format!("does not match regex pattern `{pattern}`")
    }

    /// The violation message for `string.prefix`.
    #[must_use]
    pub fn prefix_message(prefix: &str) -> String {
        format!("does not have prefix `{prefix}`")
    }

    /// The violation message for `string.suffix`.
    #[must_use]
    pub fn suffix_message(suffix: &str) -> String {
        format!("does not have suffix `{suffix}`")
    }

    /// The violation message for `string.contains`.
    #[must_use]
    pub fn contains_message(substring: &str) -> String {
        format!("does not contain substring `{substring}`")
    }

    /// The violation message for `string.not_contains`.
    #[must_use]
    pub fn not_contains_message(substring: &str) -> String {
        format!("contains substring `{substring}`")
    }

    /// The violation message for `string.in`.
    #[must_use]
    pub fn in_message(items: &[String]) -> String {
        format!("must be in list {}", super::list(items))
    }

    /// The violation message for `string.not_in`.
    #[must_use]
    pub fn not_in_message(items: &[String]) -> String {
        format!("must not be in list {}", super::list(items))
    }

    /// Rule id (and rule path) for a well-known format, e.g. `string.email`.
    #[must_use]
    pub fn well_known_id(name: &str) -> String {
        format!("string.{name}")
    }

    /// Rule id for an empty value against a well-known format,
    /// e.g. `string.email_empty`.
    #[must_use]
    pub fn well_known_empty_id(name: &str) -> String {
        format!("string.{name}_empty")
    }

    /// Whether the schema defines an `_empty` rule for the format. The empty
    /// string is a valid URI reference, so `uri_ref` has none.
    #[must_use]
    pub fn well_known_has_empty_rule(name: &str) -> bool {
        name != "uri_ref"
    }

    /// What a well-known format accepts, as its messages word it; `None`
    /// for a name this crate has no wording for.
    fn well_known_noun(name: &str) -> Option<&'static str> {
        Some(match name {
            "email" => "email address",
            "hostname" => "hostname",
            "ip" => "IP address",
            "ipv4" => "IPv4 address",
            "ipv6" => "IPv6 address",
            "uri" => "URI",
            "uri_ref" => "URI Reference",
            "address" => "hostname, or ip address",
            "uuid" => "UUID",
            "tuuid" => "trimmed UUID",
            "ip_with_prefixlen" | "ip_prefix" => "IP prefix",
            "ipv4_with_prefixlen" => "IPv4 address with prefix length",
            "ipv6_with_prefixlen" => "IPv6 address with prefix length",
            "ipv4_prefix" => "IPv4 prefix",
            "ipv6_prefix" => "IPv6 prefix",
            "host_and_port" => "host (hostname or IP address) and port pair",
            "ulid" => "ULID",
            "protobuf_fqn" => "fully-qualified Protobuf name",
            "protobuf_dot_fqn" => "fully-qualified Protobuf name with a leading dot",
            _ => return None,
        })
    }

    /// The violation message for a well-known format, e.g. `"must be a
    /// valid email address"`. Empty for a name without wording.
    #[must_use]
    pub fn well_known_message(name: &str) -> String {
        well_known_noun(name).map_or_else(String::new, |noun| format!("must be a valid {noun}"))
    }

    /// The violation message for an empty value against a well-known format.
    #[must_use]
    pub fn well_known_empty_message(name: &str) -> String {
        let noun = match name {
            "host_and_port" => Some("host and port pair"),
            _ => well_known_noun(name),
        };
        noun.map_or_else(String::new, |noun| {
            format!("value is empty, which is not a valid {noun}")
        })
    }

    #[cfg(test)]
    mod tests {
        use super::{in_message, well_known_empty_id, well_known_id};

        #[test]
        fn list_messages_keep_source_order_unquoted() {
            let items = vec!["b".to_string(), "a".to_string()];
            assert_eq!(in_message(&items), "must be in list [b, a]");
        }

        #[test]
        fn well_known_messages_follow_upstream_wording() {
            use super::{well_known_empty_message, well_known_message};

            assert_eq!(well_known_message("email"), "must be a valid email address");
            assert_eq!(
                well_known_empty_message("email"),
                "value is empty, which is not a valid email address"
            );
            assert_eq!(
                well_known_message("host_and_port"),
                "must be a valid host (hostname or IP address) and port pair"
            );
            assert_eq!(
                well_known_empty_message("host_and_port"),
                "value is empty, which is not a valid host and port pair"
            );
        }

        /// Every boolean member of the `StringRules.well_known` oneof in the
        /// vendored schema has message wording here.
        #[cfg(feature = "reflect")]
        #[test]
        fn every_well_known_format_has_wording() {
            use prost_reflect::Kind;

            let rules = crate::DESCRIPTOR_POOL
                .get_message_by_name("buf.validate.StringRules")
                .expect("StringRules is in the descriptor pool");
            let oneof = rules
                .oneofs()
                .find(|oneof| oneof.name() == "well_known")
                .expect("StringRules has a well_known oneof");
            let missing: Vec<String> = oneof
                .fields()
                .filter(|field| field.kind() == Kind::Bool)
                .map(|field| field.name().to_string())
                .filter(|name| super::well_known_noun(name).is_none())
                .collect();
            assert!(missing.is_empty(), "formats without wording: {missing:?}");
        }

        #[test]
        fn well_known_ids_compose() {
            assert_eq!(well_known_id("uri_ref"), "string.uri_ref");
            assert_eq!(
                well_known_empty_id("ip_with_prefixlen"),
                "string.ip_with_prefixlen_empty"
            );
        }
    }
}

/// Metadata for bytes rules.
pub mod bytes {
    /// Rule id for `bytes.const`.
    pub const CONST_ID: &str = "bytes.const";
    /// Rule id for `bytes.len`.
    pub const LEN_ID: &str = "bytes.len";
    /// Rule id for `bytes.min_len`.
    pub const MIN_LEN_ID: &str = "bytes.min_len";
    /// Rule id for `bytes.max_len`.
    pub const MAX_LEN_ID: &str = "bytes.max_len";
    /// Rule id for `bytes.pattern`.
    pub const PATTERN_ID: &str = "bytes.pattern";
    /// Rule id for `bytes.prefix`.
    pub const PREFIX_ID: &str = "bytes.prefix";
    /// Rule id for `bytes.suffix`.
    pub const SUFFIX_ID: &str = "bytes.suffix";
    /// Rule id for `bytes.contains`.
    pub const CONTAINS_ID: &str = "bytes.contains";
    /// Rule id for `bytes.in`.
    pub const IN_ID: &str = "bytes.in";
    /// Rule id for `bytes.not_in`.
    pub const NOT_IN_ID: &str = "bytes.not_in";

    /// Rule id for an empty value against `bytes.ip`; its rule path is
    /// `bytes.ip`.
    pub const IP_EMPTY_ID: &str = "bytes.ip_empty";
    /// The violation message for an empty value against `bytes.ip`.
    pub const IP_EMPTY_MESSAGE: &str = "value is empty, which is not a valid IP address";
    /// Rule id for `bytes.ip`.
    pub const IP_ID: &str = "bytes.ip";
    /// The violation message for `bytes.ip`.
    pub const IP_MESSAGE: &str = "must be a valid IP address";
    /// Rule id for an empty value against `bytes.ipv4`; its rule path is
    /// `bytes.ipv4`.
    pub const IPV4_EMPTY_ID: &str = "bytes.ipv4_empty";
    /// The violation message for an empty value against `bytes.ipv4`.
    pub const IPV4_EMPTY_MESSAGE: &str = "value is empty, which is not a valid IPv4 address";
    /// Rule id for `bytes.ipv4`.
    pub const IPV4_ID: &str = "bytes.ipv4";
    /// The violation message for `bytes.ipv4`.
    pub const IPV4_MESSAGE: &str = "must be a valid IPv4 address";
    /// Rule id for an empty value against `bytes.ipv6`; its rule path is
    /// `bytes.ipv6`.
    pub const IPV6_EMPTY_ID: &str = "bytes.ipv6_empty";
    /// The violation message for an empty value against `bytes.ipv6`.
    pub const IPV6_EMPTY_MESSAGE: &str = "value is empty, which is not a valid IPv6 address";
    /// Rule id for `bytes.ipv6`.
    pub const IPV6_ID: &str = "bytes.ipv6";
    /// The violation message for `bytes.ipv6`.
    pub const IPV6_MESSAGE: &str = "must be a valid IPv6 address";
    /// Rule id for an empty value against `bytes.uuid`; its rule path is
    /// `bytes.uuid`.
    pub const UUID_EMPTY_ID: &str = "bytes.uuid_empty";
    /// The violation message for an empty value against `bytes.uuid`.
    pub const UUID_EMPTY_MESSAGE: &str = "value is empty, which is not a valid UUID";
    /// Rule id for `bytes.uuid`; also the rule path of the empty variant.
    pub const UUID_ID: &str = "bytes.uuid";
    /// The violation message for `bytes.uuid`.
    pub const UUID_MESSAGE: &str = "must be a valid UUID";

    /// Lowercase hex without separators, as CEL `%x` renders bytes.
    fn hex(bytes: &[u8]) -> String {
        use std::fmt::Write as _;

        let mut out = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            // Writing to a `String` cannot fail.
            let _ = write!(out, "{byte:02x}");
        }
        out
    }

    /// Bytes as text, as CEL `%s` renders them: a run of invalid UTF-8 is
    /// one U+FFFD (`String::from_utf8_lossy` writes one per sequence).
    fn text(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len());
        let mut in_invalid_run = false;
        for chunk in bytes.utf8_chunks() {
            if !chunk.valid().is_empty() {
                out.push_str(chunk.valid());
                in_invalid_run = false;
            }
            if !chunk.invalid().is_empty() && !in_invalid_run {
                out.push(char::REPLACEMENT_CHARACTER);
                in_invalid_run = true;
            }
        }
        out
    }

    fn list(items: &[Vec<u8>]) -> String {
        super::list(items.iter().map(|item| text(item)))
    }

    /// The violation message for `bytes.const`.
    #[must_use]
    pub fn const_message(value: &[u8]) -> String {
        format!("must be {}", hex(value))
    }

    /// The violation message for `bytes.in`.
    #[must_use]
    pub fn in_message(items: &[Vec<u8>]) -> String {
        format!("must be in list {}", list(items))
    }

    /// The violation message for `bytes.not_in`.
    #[must_use]
    pub fn not_in_message(items: &[Vec<u8>]) -> String {
        format!("must not be in list {}", list(items))
    }

    /// The violation message for `bytes.len`.
    #[must_use]
    pub fn len_message(len: u64) -> String {
        format!("must be {len} bytes")
    }

    /// The violation message for `bytes.min_len`.
    #[must_use]
    pub fn min_len_message(min: u64) -> String {
        format!("must be at least {min} bytes")
    }

    /// The violation message for `bytes.max_len`.
    #[must_use]
    pub fn max_len_message(max: u64) -> String {
        format!("must be at most {max} bytes")
    }

    /// The violation message for `bytes.pattern`.
    #[must_use]
    pub fn pattern_message(pattern: &str) -> String {
        format!("must match regex pattern `{pattern}`")
    }

    /// The violation message for `bytes.prefix`.
    #[must_use]
    pub fn prefix_message(prefix: &[u8]) -> String {
        format!("does not have prefix {}", hex(prefix))
    }

    /// The violation message for `bytes.suffix`.
    #[must_use]
    pub fn suffix_message(suffix: &[u8]) -> String {
        format!("does not have suffix {}", hex(suffix))
    }

    /// The violation message for `bytes.contains`.
    #[must_use]
    pub fn contains_message(substring: &[u8]) -> String {
        format!("does not contain {}", hex(substring))
    }

    #[cfg(test)]
    mod tests {
        use super::{const_message, in_message, not_in_message, prefix_message};

        #[test]
        fn byte_messages_render_hex_and_lists_render_text() {
            assert_eq!(const_message(&[0, 153]), "must be 0099");
            assert_eq!(prefix_message(&[1, 2, 255]), "does not have prefix 0102ff");
            assert_eq!(
                in_message(&[b"foo".to_vec(), b"bar".to_vec()]),
                "must be in list [foo, bar]"
            );
        }

        /// CEL `%s`: `'%s'.format([b'\xff\xfe!'])` is `"\u{fffd}!"`.
        #[test]
        fn list_items_collapse_a_run_of_invalid_utf8() {
            assert_eq!(
                in_message(&[b"\xff\xfe!".to_vec()]),
                "must be in list [\u{fffd}!]"
            );
            assert_eq!(
                not_in_message(&[b"a\xffb\xfe".to_vec()]),
                "must not be in list [a\u{fffd}b\u{fffd}]"
            );
        }
    }
}

/// Metadata for `required` on a oneof.
pub mod oneof {
    /// The violation message for a required oneof with no member set.
    pub const REQUIRED_MESSAGE: &str = "exactly one field is required in oneof";
}

/// Metadata for repeated rules.
pub mod repeated {
    /// Rule id for `repeated.min_items`.
    pub const MIN_ITEMS_ID: &str = "repeated.min_items";
    /// Rule id for `repeated.max_items`.
    pub const MAX_ITEMS_ID: &str = "repeated.max_items";
    /// Rule id for `repeated.unique`.
    pub const UNIQUE_ID: &str = "repeated.unique";
    /// The violation message for `repeated.unique`.
    pub const UNIQUE_MESSAGE: &str = "repeated value must contain unique items";
    /// Rule-path prefix prepended to per-item violations.
    pub const ITEMS_RULE_PREFIX: &str = "repeated.items";

    /// The violation message for `repeated.min_items`.
    #[must_use]
    pub fn min_items_message(min: u64) -> String {
        format!("must contain at least {min} item(s)")
    }

    /// The violation message for `repeated.max_items`.
    #[must_use]
    pub fn max_items_message(max: u64) -> String {
        format!("must contain no more than {max} item(s)")
    }
}

/// Metadata for map rules.
pub mod map {
    /// Rule id for `map.min_pairs`.
    pub const MIN_PAIRS_ID: &str = "map.min_pairs";
    /// Rule id for `map.max_pairs`.
    pub const MAX_PAIRS_ID: &str = "map.max_pairs";
    /// Rule-path prefix prepended to per-key violations.
    pub const KEYS_RULE_PREFIX: &str = "map.keys";
    /// Rule-path prefix prepended to per-value violations.
    pub const VALUES_RULE_PREFIX: &str = "map.values";

    /// The violation message for `map.min_pairs`.
    #[must_use]
    pub fn min_pairs_message(min: u64) -> String {
        format!("map must be at least {min} entries")
    }

    /// The violation message for `map.max_pairs`.
    #[must_use]
    pub fn max_pairs_message(max: u64) -> String {
        format!("map must be at most {max} entries")
    }
}

/// Metadata for enum rules.
pub mod enumeration {
    /// Rule id for `enum.const`.
    pub const CONST_ID: &str = "enum.const";
    /// Rule id for `enum.defined_only`.
    pub const DEFINED_ONLY_ID: &str = "enum.defined_only";
    /// The violation message for `enum.defined_only`.
    pub const DEFINED_ONLY_MESSAGE: &str = "value must be one of the defined enum values";
    /// Rule id for `enum.in`.
    pub const IN_ID: &str = "enum.in";
    /// Rule id for `enum.not_in`.
    pub const NOT_IN_ID: &str = "enum.not_in";

    /// The violation message for `enum.const`.
    #[must_use]
    pub fn const_message(value: i32) -> String {
        format!("must equal {value}")
    }

    /// The violation message for `enum.in`.
    #[must_use]
    pub fn in_message(values: &[i32]) -> String {
        format!("must be in list {}", super::list(values))
    }

    /// The violation message for `enum.not_in`.
    #[must_use]
    pub fn not_in_message(values: &[i32]) -> String {
        format!("must not be in list {}", super::list(values))
    }
}

/// Metadata for `google.protobuf.FieldMask` rules.
pub mod field_mask {
    /// Rule id for `field_mask.const`.
    pub const CONST_ID: &str = "field_mask.const";
    /// Rule id for `field_mask.in`.
    pub const IN_ID: &str = "field_mask.in";
    /// Rule id for `field_mask.not_in`.
    pub const NOT_IN_ID: &str = "field_mask.not_in";

    /// The violation message for `field_mask.const`.
    #[must_use]
    pub fn const_message(paths: &[String]) -> String {
        format!("must equal paths {}", super::list(paths))
    }

    /// The violation message for `field_mask.in`.
    #[must_use]
    pub fn in_message(paths: &[String]) -> String {
        format!("must only contain paths in {}", super::list(paths))
    }

    /// The violation message for `field_mask.not_in`.
    #[must_use]
    pub fn not_in_message(paths: &[String]) -> String {
        format!("must not contain any paths in {}", super::list(paths))
    }
}

/// Metadata for bool rules.
pub mod boolean {
    /// Rule id for `bool.const`.
    pub const CONST_ID: &str = "bool.const";

    /// The violation message for `bool.const`.
    #[must_use]
    pub fn const_message(value: bool) -> String {
        format!("must equal {value}")
    }
}

/// Metadata for `google.protobuf.Any` rules.
pub mod any {
    /// Rule id for `any.in`.
    pub const IN_ID: &str = "any.in";
    /// The violation message for `any.in`.
    pub const IN_MESSAGE: &str = "type URL must be in the allow list";
    /// Rule id for `any.not_in`.
    pub const NOT_IN_ID: &str = "any.not_in";
    /// The violation message for `any.not_in`.
    pub const NOT_IN_MESSAGE: &str = "type URL must not be in the block list";
}

/// Canonical IEEE-754 handling shared by `repeated.unique` on float/double
/// fields, in both the runtime evaluator and generated validators.
pub mod float {
    /// The uniqueness key for an `f32`: `None` for NaN (NaN never equals
    /// itself, so multiple NaNs do not violate uniqueness); `+0.0` and
    /// `-0.0` collapse to the same bit pattern.
    #[must_use]
    pub fn canonical_f32_bits(value: f32) -> Option<u32> {
        if value.is_nan() {
            return None;
        }
        Some(if value == 0.0 {
            0.0_f32.to_bits()
        } else {
            value.to_bits()
        })
    }

    /// The uniqueness key for an `f64`; see [`canonical_f32_bits`].
    #[must_use]
    pub fn canonical_f64_bits(value: f64) -> Option<u64> {
        if value.is_nan() {
            return None;
        }
        Some(if value == 0.0 {
            0.0_f64.to_bits()
        } else {
            value.to_bits()
        })
    }

    #[cfg(test)]
    mod tests {
        use super::{canonical_f32_bits, canonical_f64_bits};

        #[test]
        fn nan_has_no_key_and_zeros_collapse() {
            assert_eq!(canonical_f32_bits(f32::NAN), None);
            assert_eq!(canonical_f64_bits(f64::NAN), None);
            assert_eq!(canonical_f32_bits(0.0), canonical_f32_bits(-0.0));
            assert_eq!(canonical_f64_bits(0.0), canonical_f64_bits(-0.0));
            assert_ne!(canonical_f32_bits(1.0), canonical_f32_bits(2.0));
        }
    }
}
