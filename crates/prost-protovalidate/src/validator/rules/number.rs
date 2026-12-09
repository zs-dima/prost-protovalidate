use prost_protovalidate_types::rules_meta::numeric;

use crate::config::ValidationConfig;
use crate::error::{Error, ValidationError};
use crate::violation::Violation;

/// Macro for float types: NaN/finite handling wrapped around the shared
/// numeric core.
macro_rules! float_rule_eval {
    ($name:ident, $rules_ty:ty, $value_ty:ty, $extract_method:ident, $rules_mod:ident, $prefix:literal) => {
        pub(crate) struct $name {
            inner: numeric_inner::NumericInner<$value_ty>,
            finite: bool,
        }

        impl $name {
            pub fn new(rules: &$rules_ty) -> Self {
                Self {
                    inner: numeric_inner::NumericInner::new(
                        $prefix,
                        rules.r#const,
                        extract_bounds!(rules, $rules_mod),
                        rules.r#in.clone(),
                        rules.not_in.clone(),
                    ),
                    finite: rules.finite.unwrap_or(false),
                }
            }

            pub fn tautology(&self) -> bool {
                !self.finite && self.inner.tautology()
            }

            pub fn evaluate(
                &self,
                val: &prost_reflect::Value,
                _cfg: &ValidationConfig,
            ) -> Result<(), Error> {
                let v = match val.$extract_method() {
                    Some(v) => v as $value_ty,
                    None => return Ok(()),
                };
                // Each rule is independent, as in the schema's CEL: NaN
                // violates every range rule, and `finite` does not suppress
                // the other rules.
                let nan = v.is_nan();
                let mut violations = self.inner.violations(v, nan);
                if self.finite && (nan || v.is_infinite()) {
                    violations.push(Violation::new(
                        "",
                        numeric::finite_id($prefix),
                        numeric::FINITE_MESSAGE,
                    ));
                }
                into_result(violations)
            }
        }
    };
}

/// Macro for integer types: the shared numeric core without NaN handling.
macro_rules! int_rule_eval {
    ($name:ident, $rules_ty:ty, $value_ty:ty, $extract_method:ident, $rules_mod:ident, $prefix:literal) => {
        pub(crate) struct $name {
            inner: numeric_inner::NumericInner<$value_ty>,
        }

        impl $name {
            pub fn new(rules: &$rules_ty) -> Self {
                Self {
                    inner: numeric_inner::NumericInner::new(
                        $prefix,
                        rules.r#const,
                        extract_bounds!(rules, $rules_mod),
                        rules.r#in.clone(),
                        rules.not_in.clone(),
                    ),
                }
            }

            pub fn tautology(&self) -> bool {
                self.inner.tautology()
            }

            pub fn evaluate(
                &self,
                val: &prost_reflect::Value,
                _cfg: &ValidationConfig,
            ) -> Result<(), Error> {
                let v = match val.$extract_method() {
                    Some(v) => v as $value_ty,
                    None => return Ok(()),
                };
                into_result(self.inner.violations(v, false))
            }
        }
    };
}

/// Extract `(gt, gte, lt, lte)` from a numeric rules struct's bound oneofs.
macro_rules! extract_bounds {
    ($rules:expr, $rules_mod:ident) => {{
        use prost_protovalidate_types::$rules_mod::{GreaterThan, LessThan};
        let (gt, gte) = match $rules.greater_than.as_ref() {
            Some(GreaterThan::Gt(v)) => (Some(*v), None),
            Some(GreaterThan::Gte(v)) => (None, Some(*v)),
            None => (None, None),
        };
        let (lt, lte) = match $rules.less_than.as_ref() {
            Some(LessThan::Lt(v)) => (Some(*v), None),
            Some(LessThan::Lte(v)) => (None, Some(*v)),
            None => (None, None),
        };
        (gt, gte, lt, lte)
    }};
}

mod numeric_inner {
    use prost_protovalidate_types::rules_meta::numeric;

    use super::Violation;

    /// Shared `const`/range/`in`/`not_in` evaluation for every numeric type.
    ///
    /// Rule identifiers, messages, and the bound-combination selection are
    /// resolved once at construction through
    /// [`prost_protovalidate_types::rules_meta::numeric`] — the same source
    /// the build-time code generator embeds into generated validators.
    ///
    /// `in`/`not_in` use linear `Vec` scans: `f32`/`f64` are not
    /// `Hash`/`Eq`, rule lists are hand-written in protos and tiny, and for
    /// floats IEEE `==` is exactly the comparison `contains` performs
    /// (a NaN value never equals a list member).
    pub(super) struct NumericInner<T> {
        prefix: &'static str,
        r#const: Option<T>,
        /// The `gt`/`gte` bound value, when set.
        gt_bound: Option<T>,
        /// The `lt`/`lte` bound value, when set.
        lt_bound: Option<T>,
        /// Resolved range rule (kind + id + path + message), when any bound
        /// is set.
        range: Option<numeric::RangeRule>,
        r#in: Vec<T>,
        not_in: Vec<T>,
    }

    impl<T: PartialOrd + PartialEq + std::fmt::Display + Copy> NumericInner<T> {
        pub fn new(
            prefix: &'static str,
            r#const: Option<T>,
            (gt, gte, lt, lte): (Option<T>, Option<T>, Option<T>, Option<T>),
            r#in: Vec<T>,
            not_in: Vec<T>,
        ) -> Self {
            Self {
                prefix,
                r#const,
                gt_bound: gt.or(gte),
                lt_bound: lt.or(lte),
                range: numeric::range_rule(prefix, gt, gte, lt, lte, |v| numeric::render(v)),
                r#in,
                not_in,
            }
        }

        pub fn tautology(&self) -> bool {
            self.r#const.is_none()
                && self.range.is_none()
                && self.r#in.is_empty()
                && self.not_in.is_empty()
        }

        /// Violations of `v`. `nan` marks a NaN value, which violates the
        /// range rule whatever its bounds (every comparison with NaN is
        /// false, so the bound check alone would accept it).
        pub fn violations(&self, v: T, nan: bool) -> Vec<Violation> {
            let mut violations = Vec::new();

            if let Some(c) = self.r#const {
                if v != c {
                    violations.push(Violation::new(
                        "",
                        numeric::const_id(self.prefix),
                        numeric::const_message(c),
                    ));
                }
            }

            if let Some(range) = &self.range {
                if nan || range.kind.violated(self.gt_bound, self.lt_bound, v) {
                    violations.push(
                        Violation::new("", range.rule_id.clone(), range.message.clone())
                            .with_rule_path(range.rule_path.clone()),
                    );
                }
            }

            if !self.r#in.is_empty() && !self.r#in.contains(&v) {
                violations.push(Violation::new(
                    "",
                    numeric::in_id(self.prefix),
                    numeric::in_message(&self.r#in),
                ));
            }

            if self.not_in.contains(&v) {
                violations.push(Violation::new(
                    "",
                    numeric::not_in_id(self.prefix),
                    numeric::not_in_message(&self.not_in),
                ));
            }

            violations
        }
    }
}

fn into_result(violations: Vec<Violation>) -> Result<(), Error> {
    if violations.is_empty() {
        Ok(())
    } else {
        Err(ValidationError::new(violations).into())
    }
}

// Float types
float_rule_eval!(
    FloatRuleEval,
    prost_protovalidate_types::FloatRules,
    f32,
    as_f32,
    float_rules,
    "float"
);
float_rule_eval!(
    DoubleRuleEval,
    prost_protovalidate_types::DoubleRules,
    f64,
    as_f64,
    double_rules,
    "double"
);

// Integer types
int_rule_eval!(
    Int32RuleEval,
    prost_protovalidate_types::Int32Rules,
    i32,
    as_i32,
    int32_rules,
    "int32"
);
int_rule_eval!(
    Int64RuleEval,
    prost_protovalidate_types::Int64Rules,
    i64,
    as_i64,
    int64_rules,
    "int64"
);
int_rule_eval!(
    UInt32RuleEval,
    prost_protovalidate_types::UInt32Rules,
    u32,
    as_u32,
    u_int32_rules,
    "uint32"
);
int_rule_eval!(
    UInt64RuleEval,
    prost_protovalidate_types::UInt64Rules,
    u64,
    as_u64,
    u_int64_rules,
    "uint64"
);
int_rule_eval!(
    SInt32RuleEval,
    prost_protovalidate_types::SInt32Rules,
    i32,
    as_i32,
    s_int32_rules,
    "sint32"
);
int_rule_eval!(
    SInt64RuleEval,
    prost_protovalidate_types::SInt64Rules,
    i64,
    as_i64,
    s_int64_rules,
    "sint64"
);
int_rule_eval!(
    Fixed32RuleEval,
    prost_protovalidate_types::Fixed32Rules,
    u32,
    as_u32,
    fixed32_rules,
    "fixed32"
);
int_rule_eval!(
    Fixed64RuleEval,
    prost_protovalidate_types::Fixed64Rules,
    u64,
    as_u64,
    fixed64_rules,
    "fixed64"
);
int_rule_eval!(
    SFixed32RuleEval,
    prost_protovalidate_types::SFixed32Rules,
    i32,
    as_i32,
    s_fixed32_rules,
    "sfixed32"
);
int_rule_eval!(
    SFixed64RuleEval,
    prost_protovalidate_types::SFixed64Rules,
    i64,
    as_i64,
    s_fixed64_rules,
    "sfixed64"
);
