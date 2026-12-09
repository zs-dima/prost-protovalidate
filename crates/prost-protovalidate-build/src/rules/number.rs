//! Numeric rule code generation for all 12 proto numeric types.
//!
//! Rule identifiers, messages, and bound-combination selection come from
//! [`prost_protovalidate_types::rules_meta::numeric`] — the same source the
//! runtime evaluator consumes — and are embedded into the generated code as
//! literals. The emitted comparison for each [`RangeKind`] mirrors
//! [`RangeKind::violated`]; the parity suites pin the correspondence.

use proc_macro2::TokenStream;
use quote::quote;

use prost_protovalidate_types::rules_meta::numeric::{self, RangeKind, RangeRule};
use prost_protovalidate_types::{
    DoubleRules, Fixed32Rules, Fixed64Rules, FloatRules, Int32Rules, Int64Rules, SFixed32Rules,
    SFixed64Rules, SInt32Rules, SInt64Rules, UInt32Rules, UInt64Rules,
};

/// Bind the float/double value once as `_v`, run the `inner` checks (which
/// were generated against `_v`) and append the `finite` check. Each rule is
/// independent, as in the runtime evaluator and the schema's CEL.
fn wrap_float_checks(
    prefix: &str,
    finite_required: bool,
    value_access: &TokenStream,
    proto_name: &str,
    inner: &[TokenStream],
) -> Vec<TokenStream> {
    if inner.is_empty() && !finite_required {
        return Vec::new();
    }

    let finite_check = if finite_required {
        let rule_id = numeric::finite_id(prefix);
        let message = numeric::FINITE_MESSAGE;
        quote! {
            if _v.is_nan() || _v.is_infinite() {
                violations.push(::prost_protovalidate::Violation::new(
                    #proto_name, #rule_id, #message,
                ));
            }
        }
    } else {
        quote! {}
    };

    vec![quote! {
        {
            let _v = #value_access;
            #(#inner)*
            #finite_check
        }
    }]
}

/// Extracted numeric rule metadata ready for code generation.
struct NumericParts {
    prefix: &'static str,
    /// `(value literal, resolved message)` for `const`.
    const_part: Option<(TokenStream, String)>,
    /// Resolved range rule plus the bound literals it compares against.
    range: Option<(RangeRule, Option<TokenStream>, Option<TokenStream>)>,
    in_vals: Vec<TokenStream>,
    in_message: String,
    not_in_vals: Vec<TokenStream>,
    not_in_message: String,
}

impl NumericParts {
    /// `float` adds the NaN test to the range check: every comparison with
    /// NaN is false, so the bound check alone would accept it.
    fn generate(
        self,
        value_access: &TokenStream,
        proto_name: &str,
        float: bool,
    ) -> Vec<TokenStream> {
        let mut checks = Vec::new();

        if let Some((literal, message)) = self.const_part {
            let rule_id = numeric::const_id(self.prefix);
            checks.push(quote! {
                if #value_access != #literal {
                    violations.push(::prost_protovalidate::Violation::new(
                        #proto_name, #rule_id, #message,
                    ));
                }
            });
        }

        if let Some((rule, gt, lt)) = &self.range {
            checks.extend(generate_range_check(
                rule,
                gt.as_ref(),
                lt.as_ref(),
                value_access,
                proto_name,
                float,
            ));
        }

        if !self.in_vals.is_empty() {
            let rule_id = numeric::in_id(self.prefix);
            let message = &self.in_message;
            let vals = &self.in_vals;
            checks.push(quote! {
                if ![#(#vals),*].contains(&#value_access) {
                    violations.push(::prost_protovalidate::Violation::new(
                        #proto_name, #rule_id, #message,
                    ));
                }
            });
        }

        if !self.not_in_vals.is_empty() {
            let rule_id = numeric::not_in_id(self.prefix);
            let message = &self.not_in_message;
            let vals = &self.not_in_vals;
            checks.push(quote! {
                if [#(#vals),*].contains(&#value_access) {
                    violations.push(::prost_protovalidate::Violation::new(
                        #proto_name, #rule_id, #message,
                    ));
                }
            });
        }

        checks
    }
}

/// Emit the violation check for a resolved range rule. The comparison is the
/// token-level mirror of [`RangeKind::violated`]. Also used by the duration
/// and timestamp generators, which compare `(seconds, nanos)` tuples.
pub(super) fn generate_range_check(
    rule: &RangeRule,
    gt: Option<&TokenStream>,
    lt: Option<&TokenStream>,
    value_access: &TokenStream,
    proto_name: &str,
    nan_violates: bool,
) -> Vec<TokenStream> {
    let Some(predicate) = range_predicate(rule.kind, value_access, gt, lt) else {
        return Vec::new();
    };
    let predicate = if nan_violates {
        quote! { #value_access.is_nan() || #predicate }
    } else {
        predicate
    };
    let rule_id = &rule.rule_id;
    let rule_path = &rule.rule_path;
    let message = &rule.message;
    // `unused_comparisons`: unsigned types can produce always-false
    // comparisons like `v < 0u32` for a `gte: 0` bound.
    vec![quote! {
        #[allow(unused_comparisons)]
        if #predicate {
            let mut violation = ::prost_protovalidate::Violation::new(
                #proto_name, #rule_id, #message,
            );
            violation.set_rule_path(#rule_path);
            violations.push(violation);
        }
    }]
}

/// The comparison tokens for a [`RangeKind`]; `None` when a bound the kind
/// requires is missing (unreachable for rules produced by `range_rule`).
fn range_predicate(
    kind: RangeKind,
    v: &TokenStream,
    gt: Option<&TokenStream>,
    lt: Option<&TokenStream>,
) -> Option<TokenStream> {
    Some(match kind {
        RangeKind::Gt => {
            let g = gt?;
            quote! { #v <= #g }
        }
        RangeKind::Gte => {
            let g = gt?;
            quote! { #v < #g }
        }
        RangeKind::Lt => {
            let l = lt?;
            quote! { #v >= #l }
        }
        RangeKind::Lte => {
            let l = lt?;
            quote! { #v > #l }
        }
        RangeKind::GtLt => {
            let (g, l) = gt.zip(lt)?;
            quote! { #v <= #g || #v >= #l }
        }
        RangeKind::GtLtExclusive => {
            let (g, l) = gt.zip(lt)?;
            quote! { #v >= #l && #v <= #g }
        }
        RangeKind::GtLte => {
            let (g, l) = gt.zip(lt)?;
            quote! { #v <= #g || #v > #l }
        }
        RangeKind::GtLteExclusive => {
            let (g, l) = gt.zip(lt)?;
            quote! { #v > #l && #v <= #g }
        }
        RangeKind::GteLt => {
            let (g, l) = gt.zip(lt)?;
            quote! { #v < #g || #v >= #l }
        }
        RangeKind::GteLtExclusive => {
            let (g, l) = gt.zip(lt)?;
            quote! { #v >= #l && #v < #g }
        }
        RangeKind::GteLte => {
            let (g, l) = gt.zip(lt)?;
            quote! { #v < #g || #v > #l }
        }
        RangeKind::GteLteExclusive => {
            let (g, l) = gt.zip(lt)?;
            quote! { #v > #l && #v < #g }
        }
    })
}

/// A rule value as a Rust expression in generated code.
trait RuleLiteral: Copy {
    fn literal(self) -> TokenStream;
}

macro_rules! int_literal {
    ($($ty:ty),*) => {$(
        impl RuleLiteral for $ty {
            fn literal(self) -> TokenStream {
                let value = self;
                quote! { #value }
            }
        }
    )*};
}

int_literal!(i32, i64, u32, u64);

/// `quote!` writes a float as a literal and proc-macro2 asserts it is
/// finite, so an infinite or NaN rule value needs an expression. NaN goes
/// through `from_bits`: rustc's `invalid_nan_comparisons` flags a comparison
/// with the `NAN` constant in the user's crate.
macro_rules! float_literal {
    ($($ty:ident),*) => {$(
        impl RuleLiteral for $ty {
            fn literal(self) -> TokenStream {
                let value = self;
                if value.is_finite() {
                    quote! { #value }
                } else if value.is_nan() {
                    let bits = value.to_bits();
                    quote! { $ty::from_bits(#bits) }
                } else if value.is_sign_positive() {
                    quote! { $ty::INFINITY }
                } else {
                    quote! { $ty::NEG_INFINITY }
                }
            }
        }
    )*};
}

float_literal!(f32, f64);

/// Build [`NumericParts`] from a numeric rules struct: extracts the bound
/// oneofs, resolves the shared range/NaN metadata, and captures the value
/// literals.
macro_rules! numeric_parts {
    ($rules:expr, $prefix:literal, $mod:ident) => {{
        use prost_protovalidate_types::$mod::{GreaterThan, LessThan};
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
        let gt_tokens = gt.or(gte).map(RuleLiteral::literal);
        let lt_tokens = lt.or(lte).map(RuleLiteral::literal);
        NumericParts {
            prefix: $prefix,
            const_part: $rules
                .r#const
                .map(|c| (c.literal(), numeric::const_message(c))),
            range: numeric::range_rule($prefix, gt, gte, lt, lte, |v| numeric::render(v))
                .map(|rule| (rule, gt_tokens, lt_tokens)),
            in_vals: $rules.r#in.iter().map(|v| v.literal()).collect(),
            in_message: numeric::in_message(&$rules.r#in),
            not_in_vals: $rules.not_in.iter().map(|v| v.literal()).collect(),
            not_in_message: numeric::not_in_message(&$rules.not_in),
        }
    }};
}

macro_rules! int_generator {
    ($fn_name:ident, $rules_ty:ty, $prefix:literal, $mod:ident) => {
        pub(crate) fn $fn_name(
            rules: &$rules_ty,
            value_access: &TokenStream,
            proto_name: &str,
        ) -> Vec<TokenStream> {
            numeric_parts!(rules, $prefix, $mod).generate(value_access, proto_name, false)
        }
    };
}

int_generator!(generate_int32, Int32Rules, "int32", int32_rules);
int_generator!(generate_int64, Int64Rules, "int64", int64_rules);
int_generator!(generate_uint32, UInt32Rules, "uint32", u_int32_rules);
int_generator!(generate_uint64, UInt64Rules, "uint64", u_int64_rules);
int_generator!(generate_sint32, SInt32Rules, "sint32", s_int32_rules);
int_generator!(generate_sint64, SInt64Rules, "sint64", s_int64_rules);
int_generator!(generate_fixed32, Fixed32Rules, "fixed32", fixed32_rules);
int_generator!(generate_fixed64, Fixed64Rules, "fixed64", fixed64_rules);
int_generator!(
    generate_sfixed32,
    SFixed32Rules,
    "sfixed32",
    s_fixed32_rules
);
int_generator!(
    generate_sfixed64,
    SFixed64Rules,
    "sfixed64",
    s_fixed64_rules
);

macro_rules! float_generator {
    ($fn_name:ident, $rules_ty:ty, $prefix:literal, $mod:ident) => {
        pub(crate) fn $fn_name(
            rules: &$rules_ty,
            value_access: &TokenStream,
            proto_name: &str,
        ) -> Vec<TokenStream> {
            let inner_access = quote! { _v };
            let inner =
                numeric_parts!(rules, $prefix, $mod).generate(&inner_access, proto_name, true);
            wrap_float_checks(
                $prefix,
                rules.finite == Some(true),
                value_access,
                proto_name,
                &inner,
            )
        }
    };
}

float_generator!(generate_float, FloatRules, "float", float_rules);
float_generator!(generate_double, DoubleRules, "double", double_rules);
