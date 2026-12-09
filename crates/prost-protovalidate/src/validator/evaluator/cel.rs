use std::collections::{HashMap, HashSet};
use std::num::NonZeroU64;
use std::sync::{Arc, LazyLock};

use cel::common::ast::{EntryExpr, Expr, IdedExpr, operators};
use cel::extensions::Strings;
use cel::extractors::This;
use cel::objects::Key as CelKey;
use cel::{
    Context, DeclarationError, Env, ExecutionError as CelExecutionError, Program, RuntimeOptions,
    Value as CelValue,
};
use chrono::{FixedOffset, Utc};
use prost_reflect::{
    DescriptorPool, DynamicMessage, FieldDescriptor, MessageDescriptor, ReflectMessage,
};
use prost_types::Timestamp;

use crate::config::ValidationConfig;
use crate::error::{CompilationError, Error, LimitExceededError, RuntimeError, ValidationError};
use crate::violation::Violation;

use super::cel_check::{self, StaticType};
use super::{Evaluator, MessageEvaluator};

/// What Go's `strconv.IsPrint` accepts beyond ASCII: letters, marks,
/// numbers, punctuation and symbols.
static GO_PRINTABLE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"^[\p{L}\p{M}\p{N}\p{P}\p{S}]$").expect("the pattern is valid")
});

/// `text` quoted as Go's `%q` writes it. Upstream builds the default
/// violation message with that verb; Rust's `{:?}` escapes control and
/// format characters differently (`\u{1}` for Go's `\x01`).
fn go_quote(text: &str) -> String {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    let mut utf8 = [0u8; 4];
    for c in text.chars() {
        let code = u32::from(c);
        // Writing to a `String` cannot fail.
        let _ = match c {
            '"' => out.write_str("\\\""),
            '\\' => out.write_str("\\\\"),
            '\u{07}' => out.write_str("\\a"),
            '\u{08}' => out.write_str("\\b"),
            '\u{0c}' => out.write_str("\\f"),
            '\n' => out.write_str("\\n"),
            '\r' => out.write_str("\\r"),
            '\t' => out.write_str("\\t"),
            '\u{0b}' => out.write_str("\\v"),
            ' '..='~' => out.write_char(c),
            _ if code < 0x80 => write!(out, "\\x{code:02x}"),
            _ if GO_PRINTABLE.is_match(c.encode_utf8(&mut utf8)) => out.write_char(c),
            _ if code < 0x1_0000 => write!(out, "\\u{code:04x}"),
            _ => write!(out, "\\U{code:08x}"),
        };
    }
    out.push('"');
    out
}

/// Dotted field paths used by `has(...)` in a compiled CEL program, rooted at
/// a specific top-level binding (`this`, `rules`, or `rule`).
///
/// Each entry is a vector of field names from the binding root to the field
/// queried by `has()`. When the corresponding message is reflected into CEL,
/// fields whose path is in this set are *omitted* from the resulting map if
/// they are absent — so `has()` correctly returns `false`. Fields **not** in
/// the set are emitted with default values, so direct-access expressions like
/// `this.x.y == 1` still see spec-compliant defaults.
pub(crate) type PresencePaths = HashSet<Vec<String>>;

/// Walks a compiled CEL program's AST and collects every dotted field path
/// reached by `has(<binding>.path...)`. Paths that bottom out at any other
/// identifier (comprehension variables, dynamic operands, unknown roots) are
/// ignored — those code paths fall through to the default-value branch when
/// reflecting messages, which is the safe choice.
fn collect_has_paths(program: &Program, binding: &str) -> PresencePaths {
    let mut paths = PresencePaths::new();
    for_each_expr(program.expression(), &mut |ided| match &ided.expr {
        Expr::Select(s) if s.test => {
            if let Some(path) = extract_select_path(&s.operand, &s.field, binding) {
                paths.insert(path);
            }
        }
        _ => {}
    });
    paths
}

/// Enum values a rule names, by qualified name (`pkg.Enum.VALUE`), with
/// their numbers. CEL defines such a name as an int constant.
pub(crate) type EnumConstants = HashMap<String, i64>;

/// The qualified names in `program` that `pool` defines as enum values. Any
/// other name is left alone and fails as an undeclared reference when read.
fn collect_enum_constants(program: &Program, pool: &DescriptorPool) -> EnumConstants {
    let mut constants = EnumConstants::new();
    for_each_expr(program.expression(), &mut |ided| {
        let Some(name) = qualified_name(&ided.expr) else {
            return;
        };
        let Some((enum_name, value_name)) = name.rsplit_once('.') else {
            return;
        };
        let value = pool
            .get_enum_by_name(enum_name)
            .and_then(|enumeration| enumeration.get_value_by_name(value_name));
        if let Some(value) = value {
            constants.insert(name, i64::from(value.number()));
        }
    });
    constants
}

/// `a.b.c` for field selections on an identifier; `None` for any other
/// expression, a presence test included.
fn qualified_name(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Ident(name) => Some(name.clone()),
        Expr::Select(select) if !select.test => {
            let mut name = qualified_name(&select.operand.expr)?;
            name.push('.');
            name.push_str(&select.field);
            Some(name)
        }
        _ => None,
    }
}

/// Calls `visit` on `ided` and on every expression nested in it.
fn for_each_expr<'a>(ided: &'a IdedExpr, visit: &mut impl FnMut(&'a IdedExpr)) {
    visit(ided);
    match &ided.expr {
        Expr::Select(s) => for_each_expr(&s.operand, visit),
        Expr::Call(c) => {
            if let Some(target) = &c.target {
                for_each_expr(target, visit);
            }
            for arg in &c.args {
                for_each_expr(arg, visit);
            }
        }
        Expr::Comprehension(c) => {
            for part in [
                &c.iter_range,
                &c.accu_init,
                &c.loop_cond,
                &c.loop_step,
                &c.result,
            ] {
                for_each_expr(part, visit);
            }
        }
        Expr::List(l) => {
            for el in &l.elements {
                for_each_expr(el, visit);
            }
        }
        Expr::Map(m) => for_each_entry_expr(m.entries.iter().map(|entry| &entry.expr), visit),
        Expr::Struct(s) => for_each_entry_expr(s.entries.iter().map(|entry| &entry.expr), visit),
        Expr::Unspecified | Expr::Ident(_) | Expr::Literal(_) => {}
    }
}

fn for_each_entry_expr<'a>(
    entries: impl Iterator<Item = &'a EntryExpr>,
    visit: &mut impl FnMut(&'a IdedExpr),
) {
    for entry in entries {
        match entry {
            EntryExpr::MapEntry(me) => {
                for_each_expr(&me.key, visit);
                for_each_expr(&me.value, visit);
            }
            EntryExpr::StructField(sf) => for_each_expr(&sf.value, visit),
        }
    }
}

/// Climbs a chain of non-test `Select`s starting at `operand` until it hits
/// an `Ident` matching `target_binding`, building the dotted path from root to
/// `leaf`. Index operations (`x[i]`, `x[?i]`) are stepped over without adding
/// a segment, since list elements and map values are reflected under their
/// parent field's path. Returns `None` for any other shape (comprehension
/// iterators, arbitrary expressions) — those are intentionally not registered.
fn extract_select_path(
    operand: &IdedExpr,
    leaf: &str,
    target_binding: &str,
) -> Option<Vec<String>> {
    let mut path = vec![leaf.to_string()];
    let mut current = &operand.expr;
    loop {
        match current {
            Expr::Select(s) if !s.test => {
                path.push(s.field.clone());
                current = &s.operand.expr;
            }
            Expr::Call(c)
                if c.target.is_none()
                    && c.args.len() == 2
                    && (c.func_name == operators::INDEX || c.func_name == operators::OPT_INDEX) =>
            {
                current = &c.args[0].expr;
            }
            Expr::Ident(name) if name == target_binding => {
                path.reverse();
                return Some(path);
            }
            _ => return None,
        }
    }
}

/// Where a CEL rule is declared; decides whether its violations carry a
/// rule path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CelViolationMode {
    /// Field-level rule: rule path and rule metadata.
    Field,
    /// Message-level `cel` or `cel_expression`: no rule path.
    Message,
}

pub(crate) struct CelRuleProgram {
    pub rule_id: String,
    /// The CEL source text.
    pub expression: String,
    pub message: Option<String>,
    pub rule_path: String,
    pub program: Program,
    /// Raw `rules` binding source — reflected into a CEL value per-evaluation
    /// using `rules_presence_paths`, so `has(rules.x)` and `rules.x` honour
    /// the program's actual usage of `has()`.
    pub rules_message: Option<DynamicMessage>,
    pub rule_descriptor: Option<FieldDescriptor>,
    /// Raw `rule` binding source (a single field's value, often itself a
    /// message). Reflected into a CEL value per-evaluation using
    /// `rule_presence_paths`.
    pub rule_value: Option<prost_reflect::Value>,
    /// Extension field path element for predefined rule violations.
    pub extension_element: Option<prost_protovalidate_types::FieldPathElement>,
    /// Violation output mode (field-level vs message-level).
    pub violation_mode: CelViolationMode,
    /// Dotted paths reached by `has(this. ...)` in this program's AST.
    pub this_presence_paths: PresencePaths,
    /// Dotted paths reached by `has(rules. ...)` in this program's AST.
    pub rules_presence_paths: PresencePaths,
    /// Dotted paths reached by `has(rule. ...)` in this program's AST.
    pub rule_presence_paths: PresencePaths,
    /// `true` if the program references the `now` identifier anywhere in its
    /// AST. When `false`, evaluation skips the `cfg.now_fn()` call and the
    /// associated CEL context binding — saving one `SystemTime::now()`
    /// syscall per evaluation under the default configuration.
    pub references_now: bool,
    /// Enum values the program names, bound as variables per evaluation.
    pub enum_constants: EnumConstants,
}

impl CelRuleProgram {
    /// Compile `expression` in the validator environment and check it
    /// against the type of `this`. `rule_id` defaults to the expression.
    /// Enum value names are resolved in `pool`.
    /// The fields only predefined rules carry (`rules_message`,
    /// `rule_descriptor`, `rule_value`, `extension_element`) start empty.
    pub(crate) fn compile(
        expression: String,
        rule_id: Option<String>,
        message: Option<String>,
        rule_path: String,
        violation_mode: CelViolationMode,
        this: &StaticType,
        pool: &DescriptorPool,
    ) -> Result<Self, CompilationError> {
        // `Env::compile`, not `Program::compile`: the latter expands the
        // standard macros only and would miss those of an added library.
        let program = DEFAULT_ENV
            .compile(&expression)
            .map_err(|err| err.to_string())
            .and_then(|program| {
                cel_check::check(program.expression(), this, &DEFAULT_ENV).map(|()| program)
            })
            .map_err(|cause| CompilationError {
                cause: format!("failed to compile CEL expression `{expression}`: {cause}"),
            })?;
        Ok(Self {
            rule_id: rule_id.unwrap_or_else(|| expression.clone()),
            this_presence_paths: collect_has_paths(&program, "this"),
            rules_presence_paths: collect_has_paths(&program, "rules"),
            rule_presence_paths: collect_has_paths(&program, "rule"),
            references_now: program.references().has_variable("now"),
            enum_constants: collect_enum_constants(&program, pool),
            expression,
            message,
            rule_path,
            program,
            rules_message: None,
            rule_descriptor: None,
            rule_value: None,
            extension_element: None,
            violation_mode,
        })
    }

    /// The message for a rule that evaluated to `false` and carries no
    /// message of its own.
    fn returned_false(&self) -> String {
        format!("{} returned false", go_quote(&self.expression))
    }

    fn evaluate_message_with_this(
        &self,
        msg: &DynamicMessage,
        cfg: &ValidationConfig,
    ) -> Result<Option<Violation>, Error> {
        let this = reflect_message_to_cel(msg, &self.this_presence_paths, &[])?;
        self.evaluate_with_this_value(this, cfg)
    }

    fn evaluate_value_with_this(
        &self,
        val: &prost_reflect::Value,
        cfg: &ValidationConfig,
    ) -> Result<Option<Violation>, Error> {
        let this = reflect_value_to_cel(val, &self.this_presence_paths, &[])?;
        self.evaluate_with_this_value(this, cfg)
    }

    fn evaluate_with_this_value(
        &self,
        this: CelValue,
        cfg: &ValidationConfig,
    ) -> Result<Option<Violation>, Error> {
        // Per-evaluation variables go into a child scope of the validator's
        // context, so its declarations are paid once, not per execution.
        let mut ctx = cfg.cel_context.new_inner_scope();
        ctx.add_variable_from_value("this", this);
        // One variable per whole name: `cel` resolves the most specific name
        // first, as cel-go does, so `rules.v1.Kind.A` is not a field of `rules`.
        for (name, number) in &self.enum_constants {
            ctx.add_variable_from_value(name.as_str(), CelValue::Int(*number));
        }

        if self.references_now {
            let now = (cfg.now_fn)();
            ctx.add_variable("now", timestamp_to_cel(&now)?)
                .map_err(|e| RuntimeError {
                    cause: format!("failed to bind CEL variable `now`: {e}"),
                })?;
        }
        if let Some(rule_value) = &self.rule_value {
            let rule_cel = reflect_value_to_cel(rule_value, &self.rule_presence_paths, &[])?;
            ctx.add_variable_from_value("rule", rule_cel);
        }
        if let Some(rules_msg) = &self.rules_message {
            let rules_cel = reflect_message_to_cel(rules_msg, &self.rules_presence_paths, &[])?;
            ctx.add_variable_from_value("rules", rules_cel);
        }

        let value = self.program.execute(&ctx).map_err(|err| match err {
            CelExecutionError::IterationBudgetExceeded { limit } => {
                Error::from(LimitExceededError {
                    cause: format!(
                        "CEL rule `{}` exceeded the limit of {limit} comprehension iterations",
                        self.rule_id
                    ),
                })
            }
            err => RuntimeError {
                cause: format!("failed to execute CEL rule `{}`: {err}", self.rule_id),
            }
            .into(),
        })?;

        let returned = match value {
            CelValue::Bool(true) => return Ok(None),
            CelValue::Bool(false) => None,
            CelValue::String(text) if text.is_empty() => return Ok(None),
            CelValue::String(text) => Some(text.as_ref().clone()),
            other => {
                return Err(RuntimeError {
                    cause: format!(
                        "CEL rule `{}` returned unsupported type `{}` (expected bool or string)",
                        self.rule_id,
                        other.type_of(),
                    ),
                }
                .into());
            }
        };
        Ok(Some(self.violation(returned)))
    }

    /// The violation of a failed rule. `validate.proto` defines its message:
    /// the rule's `message` when non-empty, else the string the expression
    /// returned, else `"<expression>" returned false`.
    fn violation(&self, returned: Option<String>) -> Violation {
        let message = self
            .message
            .clone()
            .filter(|message| !message.is_empty())
            .or(returned)
            .unwrap_or_else(|| self.returned_false());
        let violation = Violation::new("", self.rule_id.clone(), message);
        match self.violation_mode {
            CelViolationMode::Field => {
                self.with_rule_metadata(violation.with_rule_path(self.rule_path.clone()))
            }
            CelViolationMode::Message => violation.without_rule_path(),
        }
    }

    fn with_rule_metadata(&self, mut violation: Violation) -> Violation {
        if let Some(rule_desc) = &self.rule_descriptor {
            violation = violation.with_rule_descriptor(rule_desc.clone());
        }
        if let Some(rule_value) = &self.rule_value {
            violation = violation.with_rule_value(rule_value.clone());
        }
        if let Some(ext_element) = &self.extension_element {
            violation = violation.with_rule_extension_element(ext_element.clone());
        }
        violation
    }
}

/// Root CEL context of a validator: its environment plus `unique` and
/// `getField`. Evaluations bind their variables (`this`, `now`, `rule`,
/// `rules`) in a child scope; none of these exist in the root.
pub(crate) type CelContext = Context<'static, 'static>;

/// Comprehension iterations one rule evaluation may perform unless
/// `ValidatorOption::CelIterationLimit` says otherwise. It bounds
/// iterations, not time: a function called in a comprehension counts once
/// whatever it scans. `this.all(x, x in this)` over 40 000 elements is
/// 40 000 iterations and took 5.6 s (2026-12-09).
pub(crate) const DEFAULT_ITERATION_LIMIT: Option<NonZeroU64> = NonZeroU64::new(1_000_000);

const DECLARATIONS_FIT: &str = "protovalidate CEL declarations fit the cel standard library";

/// The environment with the default iteration limit. Rules are compiled and
/// checked against it: the limit is the only thing another validator's
/// environment changes, and neither step reads it.
pub(super) static DEFAULT_ENV: LazyLock<Arc<Env>> =
    LazyLock::new(|| Arc::new(declare_cel_env(DEFAULT_ITERATION_LIMIT).expect(DECLARATIONS_FIT)));

static DEFAULT_CONTEXT: LazyLock<Arc<CelContext>> =
    LazyLock::new(|| Arc::new(build_cel_context(DEFAULT_ITERATION_LIMIT)));

/// The context for `iteration_limit` (`None`: unlimited). Validators with
/// the default limit share one context.
pub(crate) fn cel_context(iteration_limit: Option<NonZeroU64>) -> Arc<CelContext> {
    if iteration_limit == DEFAULT_ITERATION_LIMIT {
        Arc::clone(&DEFAULT_CONTEXT)
    } else {
        Arc::new(build_cel_context(iteration_limit))
    }
}

/// Panics only if a declaration conflicts with the `cel` standard library;
/// every test that evaluates CEL would hit it.
fn build_cel_context(iteration_limit: Option<NonZeroU64>) -> CelContext {
    declare_cel_context(iteration_limit).expect(DECLARATIONS_FIT)
}

fn declare_cel_context(
    iteration_limit: Option<NonZeroU64>,
) -> Result<CelContext, DeclarationError> {
    let env = if iteration_limit == DEFAULT_ITERATION_LIMIT {
        Arc::clone(&DEFAULT_ENV)
    } else {
        Arc::new(declare_cel_env(iteration_limit)?)
    };
    // These two take any list or map, which a typed overload does not express.
    let mut ctx = Context::with_env(env);
    ctx.add_function("unique", cel_unique)?;
    ctx.add_function("getField", cel_get_field)?;
    Ok(ctx)
}

/// The standard library, the strings extension, the protovalidate member
/// functions and the iteration limit.
fn declare_cel_env(iteration_limit: Option<NonZeroU64>) -> Result<Env, DeclarationError> {
    let mut env = Env::stdlib();
    // The reference implementation enables the strings extension, `format`
    // included (protovalidate-go, `ext.Strings`).
    env.add_library(Strings::default())?;
    overloads::declare(&mut env)?;
    // `cel` reads zero as "no limit".
    env.set_options(
        RuntimeOptions::default().with_max_iterations(iteration_limit.map_or(0, NonZeroU64::get)),
    );
    Ok(env)
}

/// The error for a call whose arguments no overload of `function` accepts.
fn no_overload(function: &str) -> CelExecutionError {
    CelExecutionError::no_such_overload(function, Vec::new())
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum UniqueKey {
    Bool(bool),
    Int(i64),
    Uint(u64),
    Float(u64),
    String(Arc<String>),
    Bytes(Arc<Vec<u8>>),
}

fn unique_key(value: &CelValue) -> Option<UniqueKey> {
    match value {
        CelValue::Bool(v) => Some(UniqueKey::Bool(*v)),
        CelValue::Int(v) => Some(UniqueKey::Int(*v)),
        CelValue::UInt(v) => Some(UniqueKey::Uint(*v)),
        CelValue::Float(v) => Some(UniqueKey::Float(v.to_bits())),
        CelValue::String(v) => Some(UniqueKey::String(Arc::clone(v))),
        CelValue::Bytes(v) => Some(UniqueKey::Bytes(Arc::clone(v))),
        _ => None,
    }
}

fn cel_unique(This(this): This<CelValue>) -> Result<bool, CelExecutionError> {
    let CelValue::List(values) = this else {
        return Err(no_overload("unique"));
    };

    let mut seen = HashSet::with_capacity(values.len());
    for value in values.iter() {
        let Some(key) = unique_key(value) else {
            return Err(no_overload("unique"));
        };
        if !seen.insert(key) {
            return Ok(false);
        }
    }
    Ok(true)
}

#[allow(clippy::needless_pass_by_value)]
fn cel_get_field(
    This(this): This<CelValue>,
    field_name: Arc<String>,
) -> Result<CelValue, CelExecutionError> {
    let CelValue::Map(map) = this else {
        return Err(no_overload("getField"));
    };
    map.get(&CelKey::String(Arc::clone(&field_name)))
        .cloned()
        .ok_or_else(|| CelExecutionError::no_such_key(field_name.as_ref()))
}

/// The protovalidate member functions as typed overloads: `cel_check` reads
/// the declarations to reject a receiver of the wrong type.
mod overloads {
    // `cel::add_member_overload!` passes every argument by reference.
    #![allow(clippy::trivially_copy_pass_by_ref)]

    use cel::common::types::{CelBool, CelBytes, CelDouble, CelInt, CelString};
    use cel::{DeclarationError, Env};

    use crate::formats;

    #[rustfmt::skip]
    pub(super) fn declare(env: &mut Env) -> Result<(), DeclarationError> {
        // protovalidate extends these standard string functions to bytes.
        cel::add_member_overload!(env, fn bytes_contains: (CelBytes, CelBytes) -> CelBool, name = "contains")?;
        cel::add_member_overload!(env, fn bytes_starts_with: (CelBytes, CelBytes) -> CelBool, name = "startsWith")?;
        cel::add_member_overload!(env, fn bytes_ends_with: (CelBytes, CelBytes) -> CelBool, name = "endsWith")?;
        cel::add_member_overload!(env, fn is_nan: (CelDouble) -> CelBool)?;
        cel::add_member_overload!(env, fn is_inf: (CelDouble) -> CelBool)?;
        cel::add_member_overload!(env, fn is_inf_sign: (CelDouble, CelInt) -> CelBool, name = "isInf")?;
        cel::add_member_overload!(env, fn is_hostname: (CelString) -> CelBool)?;
        cel::add_member_overload!(env, fn is_email: (CelString) -> CelBool)?;
        cel::add_member_overload!(env, fn is_ip: (CelString) -> CelBool)?;
        cel::add_member_overload!(env, fn is_ip_version: (CelString, CelInt) -> CelBool, name = "isIp")?;
        cel::add_member_overload!(env, fn is_ip_prefix: (CelString) -> CelBool)?;
        cel::add_member_overload!(env, fn is_ip_prefix_version: (CelString, CelInt) -> CelBool, name = "isIpPrefix")?;
        cel::add_member_overload!(env, fn is_ip_prefix_strict: (CelString, CelBool) -> CelBool, name = "isIpPrefix")?;
        cel::add_member_overload!(env, fn is_ip_prefix_version_strict: (CelString, CelInt, CelBool) -> CelBool, name = "isIpPrefix")?;
        cel::add_member_overload!(env, fn is_uri: (CelString) -> CelBool)?;
        cel::add_member_overload!(env, fn is_uri_ref: (CelString) -> CelBool)?;
        cel::add_member_overload!(env, fn is_host_and_port: (CelString, CelBool) -> CelBool)?;
        Ok(())
    }

    /// Every value contains the empty sequence, as for strings.
    fn bytes_contains(this: &CelBytes<'_>, needle: &CelBytes<'_>) -> CelBool {
        let (haystack, needle) = (this.inner(), needle.inner());
        CelBool::from(needle.is_empty() || haystack.windows(needle.len()).any(|w| w == needle))
    }

    fn bytes_starts_with(this: &CelBytes<'_>, prefix: &CelBytes<'_>) -> CelBool {
        CelBool::from(this.inner().starts_with(prefix.inner()))
    }

    fn bytes_ends_with(this: &CelBytes<'_>, suffix: &CelBytes<'_>) -> CelBool {
        CelBool::from(this.inner().ends_with(suffix.inner()))
    }

    fn is_nan(this: &CelDouble) -> CelBool {
        CelBool::from(this.inner().is_nan())
    }

    fn is_inf(this: &CelDouble) -> CelBool {
        CelBool::from(this.inner().is_infinite())
    }

    /// A positive `sign` asks for +∞, a negative one for -∞, zero for either.
    fn is_inf_sign(this: &CelDouble, sign: &CelInt) -> CelBool {
        let (value, sign) = (*this.inner(), *sign.inner());
        CelBool::from(value.is_infinite() && (sign == 0 || (sign > 0) == value.is_sign_positive()))
    }

    fn is_hostname(this: &CelString<'_>) -> CelBool {
        CelBool::from(formats::is_hostname(this.inner()))
    }

    fn is_email(this: &CelString<'_>) -> CelBool {
        CelBool::from(formats::is_email(this.inner()))
    }

    fn is_ip(this: &CelString<'_>) -> CelBool {
        CelBool::from(formats::is_ip_with_version(this.inner(), 0))
    }

    fn is_ip_version(this: &CelString<'_>, version: &CelInt) -> CelBool {
        CelBool::from(formats::is_ip_with_version(this.inner(), *version.inner()))
    }

    fn is_ip_prefix(this: &CelString<'_>) -> CelBool {
        CelBool::from(formats::is_ip_prefix_with_options(this.inner(), 0, false))
    }

    fn is_ip_prefix_version(this: &CelString<'_>, version: &CelInt) -> CelBool {
        let valid = formats::is_ip_prefix_with_options(this.inner(), *version.inner(), false);
        CelBool::from(valid)
    }

    fn is_ip_prefix_strict(this: &CelString<'_>, strict: &CelBool) -> CelBool {
        CelBool::from(formats::is_ip_prefix_with_options(
            this.inner(),
            0,
            *strict.inner(),
        ))
    }

    fn is_ip_prefix_version_strict(
        this: &CelString<'_>,
        version: &CelInt,
        strict: &CelBool,
    ) -> CelBool {
        let valid =
            formats::is_ip_prefix_with_options(this.inner(), *version.inner(), *strict.inner());
        CelBool::from(valid)
    }

    fn is_uri(this: &CelString<'_>) -> CelBool {
        CelBool::from(formats::is_uri(this.inner()))
    }

    fn is_uri_ref(this: &CelString<'_>) -> CelBool {
        CelBool::from(formats::is_uri_ref(this.inner()))
    }

    fn is_host_and_port(this: &CelString<'_>, port_required: &CelBool) -> CelBool {
        CelBool::from(formats::is_host_and_port(
            this.inner(),
            *port_required.inner(),
        ))
    }
}

fn timestamp_to_cel(ts: &Timestamp) -> Result<cel::Timestamp, RuntimeError> {
    if !(0..=999_999_999).contains(&ts.nanos) {
        return Err(RuntimeError {
            cause: format!(
                "invalid timestamp nanos `{}` for CEL `now` binding",
                ts.nanos
            ),
        });
    }

    #[allow(clippy::cast_sign_loss)]
    let nanos_u32 = ts.nanos as u32;
    let Some(utc_dt) = chrono::DateTime::<Utc>::from_timestamp(ts.seconds, nanos_u32) else {
        return Err(RuntimeError {
            cause: format!(
                "invalid timestamp `{}` seconds / `{}` nanos for CEL `now` binding",
                ts.seconds, ts.nanos
            ),
        });
    };
    let Some(offset) = FixedOffset::east_opt(0) else {
        return Err(RuntimeError {
            cause: "failed to construct UTC fixed offset for CEL timestamp".to_string(),
        });
    };
    let fixed = utc_dt.with_timezone(&offset);
    Ok(cel::Timestamp(fixed))
}

/// CEL evaluator for message-level expressions.
pub(crate) struct CelMessageEval {
    pub programs: Vec<CelRuleProgram>,
}

impl MessageEvaluator for CelMessageEval {
    fn tautology(&self) -> bool {
        self.programs.is_empty()
    }

    fn evaluate_message(&self, msg: &DynamicMessage, cfg: &ValidationConfig) -> Result<(), Error> {
        let mut violations = Vec::new();
        for program in &self.programs {
            if let Some(violation) = program.evaluate_message_with_this(msg, cfg)? {
                violations.push(violation);
                if cfg.fail_fast {
                    break;
                }
            }
        }

        if violations.is_empty() {
            Ok(())
        } else {
            Err(ValidationError::new(violations).into())
        }
    }
}

/// CEL evaluator for field-level expressions.
pub(crate) struct CelFieldEval {
    pub programs: Vec<CelRuleProgram>,
}

impl Evaluator for CelFieldEval {
    fn tautology(&self) -> bool {
        self.programs.is_empty()
    }

    fn evaluate(
        &self,
        _msg: &DynamicMessage,
        val: &prost_reflect::Value,
        cfg: &ValidationConfig,
    ) -> Result<(), Error> {
        let mut violations = Vec::new();
        for program in &self.programs {
            if let Some(violation) = program.evaluate_value_with_this(val, cfg)? {
                violations.push(violation);
                if cfg.fail_fast {
                    break;
                }
            }
        }

        if violations.is_empty() {
            Ok(())
        } else {
            Err(ValidationError::new(violations).into())
        }
    }
}

pub(crate) fn compile_programs(
    simple_exprs: &[String],
    rules: &[prost_protovalidate_types::Rule],
    path_prefix: &str,
    mode: CelViolationMode,
    this: &StaticType,
    pool: &DescriptorPool,
) -> Result<Vec<CelRuleProgram>, CompilationError> {
    let simple = simple_exprs.iter().enumerate().map(|(idx, expr)| {
        CelRuleProgram::compile(
            expr.clone(),
            None,
            None,
            format!("{path_prefix}_expression[{idx}]"),
            mode,
            this,
            pool,
        )
    });
    let full = rules.iter().enumerate().map(|(idx, rule)| {
        let expr = rule.expression.clone().ok_or_else(|| CompilationError {
            cause: format!("missing CEL expression in `{path_prefix}` rule at index {idx}"),
        })?;
        CelRuleProgram::compile(
            expr,
            rule.id.clone(),
            rule.message.clone(),
            format!("{path_prefix}[{idx}]"),
            mode,
            this,
            pool,
        )
    });
    simple.chain(full).collect()
}

fn reflect_message_to_cel(
    msg: &DynamicMessage,
    presence_paths: &PresencePaths,
    current_path: &[String],
) -> Result<CelValue, RuntimeError> {
    // Unwrap well-known wrapper types to their inner scalar value.
    if let Some(cel) = try_unwrap_well_known_message(msg) {
        return Ok(cel);
    }
    let mut out: HashMap<CelKey, CelValue> = HashMap::new();
    for field in msg.descriptor().fields() {
        let has_field = msg.has_field(&field);
        let field_name = field.name().to_string();
        let mut field_path = Vec::with_capacity(current_path.len() + 1);
        field_path.extend_from_slice(current_path);
        field_path.push(field_name.clone());

        let value = if has_field || field.is_map() || field.is_list() {
            reflect_value_to_cel(&msg.get_field(&field), presence_paths, &field_path)?
        } else if presence_paths.contains(&field_path) {
            // `has()` is used on this exact path — omit the key so the CEL
            // map-key check correctly returns `false` for the absent field.
            continue;
        } else if let Some(message_desc) = field.kind().as_message() {
            absent_message_to_cel(message_desc, presence_paths, &field_path)?
        } else {
            reflect_value_to_cel(&field.default_value(), presence_paths, &field_path)?
        };
        out.insert(CelKey::String(Arc::new(field_name)), value);
    }
    Ok(CelValue::Map(out.into()))
}

/// Unwrap well-known protobuf wrapper types, Duration, and Timestamp to native CEL values.
fn try_unwrap_well_known_message(msg: &DynamicMessage) -> Option<CelValue> {
    match msg.descriptor().full_name() {
        "google.protobuf.BoolValue" => {
            let v = msg
                .get_field_by_name("value")
                .is_some_and(|v| v.as_bool().unwrap_or(false));
            Some(CelValue::Bool(v))
        }
        "google.protobuf.Int32Value" => {
            let v = msg
                .get_field_by_name("value")
                .map_or(0, |v| v.as_i32().unwrap_or(0));
            Some(CelValue::Int(i64::from(v)))
        }
        "google.protobuf.Int64Value" => {
            let v = msg
                .get_field_by_name("value")
                .map_or(0, |v| v.as_i64().unwrap_or(0));
            Some(CelValue::Int(v))
        }
        "google.protobuf.UInt32Value" => {
            let v = msg
                .get_field_by_name("value")
                .map_or(0, |v| v.as_u32().unwrap_or(0));
            Some(CelValue::UInt(u64::from(v)))
        }
        "google.protobuf.UInt64Value" => {
            let v = msg
                .get_field_by_name("value")
                .map_or(0, |v| v.as_u64().unwrap_or(0));
            Some(CelValue::UInt(v))
        }
        "google.protobuf.FloatValue" => {
            let v = msg
                .get_field_by_name("value")
                .map_or(0.0, |v| v.as_f32().map_or(0.0, f64::from));
            Some(CelValue::Float(v))
        }
        "google.protobuf.DoubleValue" => {
            let v = msg
                .get_field_by_name("value")
                .map_or(0.0, |v| v.as_f64().unwrap_or(0.0));
            Some(CelValue::Float(v))
        }
        "google.protobuf.StringValue" => {
            let v = msg
                .get_field_by_name("value")
                .map_or_else(String::new, |v| v.as_str().unwrap_or("").to_string());
            Some(CelValue::String(Arc::new(v)))
        }
        "google.protobuf.BytesValue" => {
            let v = msg.get_field_by_name("value").map_or_else(Vec::new, |v| {
                v.as_bytes().map_or_else(Vec::new, |b| b.to_vec())
            });
            Some(CelValue::Bytes(Arc::new(v)))
        }
        "google.protobuf.Duration" => {
            let seconds = msg
                .get_field_by_name("seconds")
                .map_or(0i64, |v| v.as_i64().unwrap_or(0));
            let nanos = msg
                .get_field_by_name("nanos")
                .map_or(0i32, |v| v.as_i32().unwrap_or(0));
            // `seconds` and `nanos` carry the same sign.
            let duration = chrono::TimeDelta::try_seconds(seconds)
                .and_then(|d| d.checked_add(&chrono::TimeDelta::nanoseconds(i64::from(nanos))))
                .unwrap_or(chrono::TimeDelta::zero());
            Some(CelValue::Duration(duration))
        }
        "google.protobuf.Timestamp" => {
            let seconds = msg
                .get_field_by_name("seconds")
                .map_or(0i64, |v| v.as_i64().unwrap_or(0));
            let nanos = msg
                .get_field_by_name("nanos")
                .map_or(0i32, |v| v.as_i32().unwrap_or(0));
            #[allow(clippy::cast_sign_loss)]
            let nanos_u32 = nanos.max(0) as u32;
            if let Some(utc_dt) = chrono::DateTime::<Utc>::from_timestamp(seconds, nanos_u32) {
                if let Some(offset) = FixedOffset::east_opt(0) {
                    return Some(CelValue::Timestamp(utc_dt.with_timezone(&offset)));
                }
            }
            // Fall through to Map representation if timestamp is invalid
            None
        }
        _ => None,
    }
}

fn absent_message_to_cel(
    message: &MessageDescriptor,
    presence_paths: &PresencePaths,
    current_path: &[String],
) -> Result<CelValue, RuntimeError> {
    let mut out: HashMap<CelKey, CelValue> = HashMap::new();

    for field in message.fields() {
        let field_name = field.name().to_string();
        let mut field_path = Vec::with_capacity(current_path.len() + 1);
        field_path.extend_from_slice(current_path);
        field_path.push(field_name.clone());

        if presence_paths.contains(&field_path) {
            // `has()` is used on this nested path through an absent message —
            // omit the key so `has()` correctly reports `false`.
            continue;
        }

        let value = if field.kind().as_message().is_some() && !field.is_map() && !field.is_list() {
            // For absent nested messages, expose a shallow object so chained
            // selectors can read scalar defaults without infinite recursion.
            CelValue::Map(HashMap::<CelKey, CelValue>::new().into())
        } else {
            reflect_value_to_cel(&field.default_value(), presence_paths, &field_path)?
        };
        out.insert(CelKey::String(Arc::new(field_name)), value);
    }

    Ok(CelValue::Map(out.into()))
}

fn reflect_map_key_to_cel(key: &prost_reflect::MapKey) -> CelKey {
    match key {
        prost_reflect::MapKey::Bool(v) => CelKey::Bool(*v),
        prost_reflect::MapKey::I32(v) => CelKey::Int(i64::from(*v)),
        prost_reflect::MapKey::I64(v) => CelKey::Int(*v),
        prost_reflect::MapKey::U32(v) => CelKey::Uint(u64::from(*v)),
        prost_reflect::MapKey::U64(v) => CelKey::Uint(*v),
        prost_reflect::MapKey::String(v) => CelKey::String(Arc::new(v.clone())),
    }
}

fn reflect_value_to_cel(
    value: &prost_reflect::Value,
    presence_paths: &PresencePaths,
    current_path: &[String],
) -> Result<CelValue, RuntimeError> {
    match value {
        prost_reflect::Value::Bool(v) => Ok(CelValue::Bool(*v)),
        prost_reflect::Value::I32(v) | prost_reflect::Value::EnumNumber(v) => {
            Ok(CelValue::Int(i64::from(*v)))
        }
        prost_reflect::Value::I64(v) => Ok(CelValue::Int(*v)),
        prost_reflect::Value::U32(v) => Ok(CelValue::UInt(u64::from(*v))),
        prost_reflect::Value::U64(v) => Ok(CelValue::UInt(*v)),
        prost_reflect::Value::F32(v) => Ok(CelValue::Float(f64::from(*v))),
        prost_reflect::Value::F64(v) => Ok(CelValue::Float(*v)),
        prost_reflect::Value::String(v) => Ok(CelValue::String(Arc::new(v.clone()))),
        prost_reflect::Value::Bytes(v) => Ok(CelValue::Bytes(Arc::new(v.to_vec()))),
        prost_reflect::Value::Message(m) => reflect_message_to_cel(m, presence_paths, current_path),
        prost_reflect::Value::List(values) => {
            // List elements share the parent list's path; `extract_select_path`
            // skips index operations so `has(this.list[0].x)` matches.
            let mut out = Vec::with_capacity(values.len());
            for value in values {
                out.push(reflect_value_to_cel(value, presence_paths, current_path)?);
            }
            Ok(CelValue::List(Arc::new(out)))
        }
        prost_reflect::Value::Map(map) => {
            let mut out: HashMap<CelKey, CelValue> = HashMap::with_capacity(map.len());
            for (key, value) in map {
                out.insert(
                    reflect_map_key_to_cel(key),
                    reflect_value_to_cel(value, presence_paths, current_path)?,
                );
            }
            Ok(CelValue::Map(out.into()))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;

    use cel::objects::Key as CelKey;
    use pretty_assertions::assert_eq;

    use super::*;
    use crate::config::ValidationConfig;
    use crate::error::Error;

    fn no_presence() -> PresencePaths {
        PresencePaths::new()
    }

    /// `now` is bound only for a program that reads it. A comprehension
    /// variable of that name is not a read of the binding.
    #[test]
    fn references_now_only_when_the_binding_is_read() {
        for (expression, expected) in [
            ("now > timestamp('2020-01-01T00:00:00Z')", true),
            ("this > 0", false),
            (
                "[1, 2, 3].all(x, x > 0) && now > timestamp('2020-01-01T00:00:00Z')",
                true,
            ),
            (
                "has(this.x) && now > timestamp('2020-01-01T00:00:00Z')",
                true,
            ),
            ("now.getSeconds() > 0", true),
            ("{'k': now}.size() > 0", true),
            ("{'k': this}.size() > 0", false),
            ("[1, 2].all(now, now > 0)", false),
            (
                "[1, 2].all(now, now > 0) && now > timestamp('2020-01-01T00:00:00Z')",
                true,
            ),
        ] {
            let program = rule_program(expression, None, CelViolationMode::Field);
            assert_eq!(program.references_now, expected, "{expression}");
        }
    }

    #[test]
    fn reflect_value_to_cel_passes_through_non_finite_floats() {
        let nan = reflect_value_to_cel(&prost_reflect::Value::F32(f32::NAN), &no_presence(), &[])
            .expect("NaN should convert to CEL value");
        let CelValue::Float(v) = nan else {
            panic!("expected float value");
        };
        assert!(v.is_nan());

        let inf = reflect_value_to_cel(
            &prost_reflect::Value::F64(f64::INFINITY),
            &no_presence(),
            &[],
        )
        .expect("Infinity should convert to CEL value");
        assert_eq!(inf, CelValue::Float(f64::INFINITY));

        let neg_inf = reflect_value_to_cel(
            &prost_reflect::Value::F64(f64::NEG_INFINITY),
            &no_presence(),
            &[],
        )
        .expect("NEG_INFINITY should convert to CEL value");
        assert_eq!(neg_inf, CelValue::Float(f64::NEG_INFINITY));
    }

    #[test]
    fn reflect_value_to_cel_passes_through_nested_non_finite_values() {
        let value = prost_reflect::Value::List(vec![prost_reflect::Value::F64(f64::NEG_INFINITY)]);
        let cel = reflect_value_to_cel(&value, &no_presence(), &[])
            .expect("nested Infinity should convert");
        let CelValue::List(items) = cel else {
            panic!("expected list value");
        };
        assert_eq!(items[0], CelValue::Float(f64::NEG_INFINITY));
    }

    #[test]
    fn reflect_value_to_cel_preserves_map_key_types() {
        let mut map = HashMap::new();
        map.insert(
            prost_reflect::MapKey::I32(1),
            prost_reflect::Value::String("one".to_string()),
        );
        let value = prost_reflect::Value::Map(map);
        let cel_value =
            reflect_value_to_cel(&value, &no_presence(), &[]).expect("conversion should succeed");
        let CelValue::Map(map) = cel_value else {
            panic!("expected map value");
        };

        assert!(map.get(&CelKey::Int(1)).is_some());
        assert!(
            map.get(&CelKey::String(Arc::new("1".to_string())))
                .is_none()
        );
    }

    #[test]
    fn go_compat_cel_helper_functions_are_available() {
        let mut ctx = build_cel_context(DEFAULT_ITERATION_LIMIT);
        ctx.add_variable_from_value("f", f64::INFINITY);

        let unique = Program::compile("[1, 2, 2].unique()")
            .expect("program should compile")
            .execute(&ctx)
            .expect("execution should succeed");
        assert_eq!(unique, CelValue::Bool(false));

        let get_field = Program::compile("getField({'a': 1}, 'a')")
            .expect("program should compile")
            .execute(&ctx)
            .expect("execution should succeed");
        assert_eq!(get_field, CelValue::Int(1));

        let ip_prefix = Program::compile("'192.168.1.0/24'.isIpPrefix(4, true)")
            .expect("program should compile")
            .execute(&ctx)
            .expect("execution should succeed");
        assert_eq!(ip_prefix, CelValue::Bool(true));

        let is_inf = Program::compile("f.isInf(1)")
            .expect("program should compile")
            .execute(&ctx)
            .expect("execution should succeed");
        assert_eq!(is_inf, CelValue::Bool(true));

        let bytes_prefix = Program::compile("b'foobar'.startsWith(b'foo')")
            .expect("program should compile")
            .execute(&ctx)
            .expect("execution should succeed");
        assert_eq!(bytes_prefix, CelValue::Bool(true));
    }

    #[test]
    fn contains_handles_empty_bytes_needle() {
        let ctx = build_cel_context(DEFAULT_ITERATION_LIMIT);
        for (expr, expected) in [
            ("b'foo'.contains(b'')", true),
            ("b''.contains(b'')", true),
            ("b''.contains(b'foo')", false),
            ("b'foo\\x00bar'.contains(b'\\x00bar')", true),
            ("'foo'.contains('')", true),
            ("b'ab'.startsWith(b'')", true),
            ("b'ab'.endsWith(b'b')", true),
        ] {
            let got = Program::compile(expr)
                .expect("program should compile")
                .execute(&ctx)
                .expect("execution should succeed");
            assert_eq!(got, CelValue::Bool(expected), "{expr}");
        }
    }

    #[test]
    fn compile_programs_covers_empty_success_and_compile_failures() {
        let empty = compile_programs(
            &[],
            &[],
            "cel",
            CelViolationMode::Field,
            &StaticType::Dyn,
            &DescriptorPool::new(),
        )
        .expect("empty compile should succeed");
        assert!(empty.is_empty());

        let ok_rules = vec![
            prost_protovalidate_types::Rule {
                id: Some("foo".to_string()),
                expression: Some("this == 123".to_string()),
                ..prost_protovalidate_types::Rule::default()
            },
            prost_protovalidate_types::Rule {
                id: Some("bar".to_string()),
                expression: Some("'a string'".to_string()),
                ..prost_protovalidate_types::Rule::default()
            },
        ];
        let compiled = compile_programs(
            &[],
            &ok_rules,
            "cel",
            CelViolationMode::Field,
            &StaticType::Dyn,
            &DescriptorPool::new(),
        )
        .expect("valid CEL rules compile");
        assert_eq!(compiled.len(), 2);

        let bad_syntax = vec![prost_protovalidate_types::Rule {
            id: Some("bad".to_string()),
            expression: Some("!@#$%^&".to_string()),
            ..prost_protovalidate_types::Rule::default()
        }];
        assert!(
            compile_programs(
                &[],
                &bad_syntax,
                "cel",
                CelViolationMode::Field,
                &StaticType::Dyn,
                &DescriptorPool::new(),
            )
            .is_err()
        );

        let missing_expression = vec![prost_protovalidate_types::Rule {
            id: Some("missing".to_string()),
            expression: None,
            ..prost_protovalidate_types::Rule::default()
        }];
        assert!(
            compile_programs(
                &[],
                &missing_expression,
                "cel",
                CelViolationMode::Field,
                &StaticType::Dyn,
                &DescriptorPool::new(),
            )
            .is_err()
        );
    }

    fn rule_program(
        expression: &str,
        message: Option<&str>,
        mode: CelViolationMode,
    ) -> CelRuleProgram {
        CelRuleProgram::compile(
            expression.to_string(),
            Some("id".to_string()),
            message.map(str::to_string),
            "cel[0]".to_string(),
            mode,
            &StaticType::Dyn,
            &DescriptorPool::new(),
        )
        .expect("rule should compile")
    }

    /// A qualified enum value name is collected with its number. A name the
    /// pool does not define, a presence test and a field path are not.
    #[test]
    fn enum_constants_are_the_enum_values_a_program_names() {
        let program = DEFAULT_ENV
            .compile(
                "this.ignore == buf.validate.Ignore.IGNORE_ALWAYS \
                 || this.ignore == buf.validate.Ignore.NOPE \
                 || has(buf.validate.Ignore.IGNORE_IF_ZERO_VALUE) \
                 || [buf.validate.KnownRegex.KNOWN_REGEX_HTTP_HEADER_VALUE].size() == 1",
            )
            .expect("expression parses");
        assert_eq!(
            collect_enum_constants(&program, &prost_protovalidate_types::DESCRIPTOR_POOL),
            EnumConstants::from([
                ("buf.validate.Ignore.IGNORE_ALWAYS".to_string(), 3),
                (
                    "buf.validate.KnownRegex.KNOWN_REGEX_HTTP_HEADER_VALUE".to_string(),
                    2
                ),
            ])
        );
    }

    /// `validate.proto`, `Rule.message`: a non-empty message wins over the
    /// string the expression returns; without either the message is
    /// `"<expression>" returned false`. Field- and message-level rules agree.
    #[test]
    fn violation_message_follows_the_rule_definition() {
        let cfg = ValidationConfig::default();
        for mode in [CelViolationMode::Field, CelViolationMode::Message] {
            for (expression, message, expected) in [
                ("false", Some("own text"), "own text"),
                ("'returned text'", Some("own text"), "own text"),
                ("'returned text'", None, "returned text"),
                ("'returned text'", Some(""), "returned text"),
                ("false", None, "\"false\" returned false"),
                ("false", Some(""), "\"false\" returned false"),
            ] {
                let violation = rule_program(expression, message, mode)
                    .evaluate_value_with_this(&prost_reflect::Value::Bool(false), &cfg)
                    .expect("rule should evaluate")
                    .expect("rule should be violated");
                assert_eq!(
                    violation.message(),
                    expected,
                    "{expression} / {message:?} / {mode:?}"
                );
            }
        }
    }

    /// Edge inputs a validated message can carry. `cel` 0.13 counted bytes in
    /// `size()`, panicked on `-int64::MIN` and on `b''` as a `contains`
    /// argument, and converted NaN to an int.
    #[test]
    fn builtins_follow_the_cel_spec_on_edge_inputs() {
        let ctx = build_cel_context(DEFAULT_ITERATION_LIMIT);
        for (expr, expected) in [
            ("'h\u{e9}llo'.size() == 5", Some(true)),
            ("size('\u{1f44d}') == 1", Some(true)),
            ("b'\\xc3\\xa9'.size() == 2", Some(true)),
            ("-(-9223372036854775807 - 1) > 0", None),
            ("9223372036854775807 + 1 > 0", None),
            ("1 / 0 > 0", None),
            ("int(0.0 / 0.0) == 0", None),
            ("duration('99999999999999999999h') > duration('1s')", None),
            ("int(timestamp('1970-01-01T00:00:07Z')) == 7", Some(true)),
        ] {
            let got = Program::compile(expr)
                .expect("program should compile")
                .execute(&ctx)
                .ok();
            assert_eq!(got, expected.map(CelValue::Bool), "{expr}");
        }
    }

    #[test]
    fn cel_rule_program_and_set_evaluation_matches_expected_violation_paths() {
        let cfg = ValidationConfig::default();

        let bool_program = CelRuleProgram {
            rule_id: "foo".to_string(),
            expression: String::new(),
            message: Some("fizz".to_string()),
            rule_path: "cel[0]".to_string(),
            program: Program::compile("false").expect("program should compile"),
            rules_message: None,
            rule_descriptor: None,
            rule_value: None,
            extension_element: None,
            violation_mode: CelViolationMode::Field,
            this_presence_paths: no_presence(),
            rules_presence_paths: no_presence(),
            rule_presence_paths: no_presence(),
            references_now: false,
            enum_constants: EnumConstants::new(),
        };
        let string_program = CelRuleProgram {
            rule_id: "bar".to_string(),
            expression: String::new(),
            message: None,
            rule_path: "cel[1]".to_string(),
            program: Program::compile("'buzz'").expect("program should compile"),
            rules_message: None,
            rule_descriptor: None,
            rule_value: None,
            extension_element: None,
            violation_mode: CelViolationMode::Field,
            this_presence_paths: no_presence(),
            rules_presence_paths: no_presence(),
            rule_presence_paths: no_presence(),
            references_now: false,
            enum_constants: EnumConstants::new(),
        };

        let bool_violation = bool_program
            .evaluate_value_with_this(&prost_reflect::Value::Bool(false), &cfg)
            .expect("bool rule should evaluate")
            .expect("false should produce violation");
        assert_eq!(bool_violation.rule_id(), "foo");
        assert_eq!(bool_violation.message(), "fizz");

        let string_violation = string_program
            .evaluate_value_with_this(&prost_reflect::Value::Bool(false), &cfg)
            .expect("string rule should evaluate")
            .expect("non-empty string should produce violation");
        assert_eq!(string_violation.rule_id(), "bar");
        assert_eq!(string_violation.message(), "buzz");

        let invalid_type_program = CelRuleProgram {
            rule_id: "bad_type".to_string(),
            expression: String::new(),
            message: None,
            rule_path: "cel[2]".to_string(),
            program: Program::compile("1.23").expect("program should compile"),
            rules_message: None,
            rule_descriptor: None,
            rule_value: None,
            extension_element: None,
            violation_mode: CelViolationMode::Field,
            this_presence_paths: no_presence(),
            rules_presence_paths: no_presence(),
            rule_presence_paths: no_presence(),
            references_now: false,
            enum_constants: EnumConstants::new(),
        };
        assert!(matches!(
            invalid_type_program.evaluate_value_with_this(&prost_reflect::Value::Bool(false), &cfg),
            Err(Error::Runtime(_))
        ));

        let eval = CelFieldEval {
            programs: vec![bool_program, string_program],
        };
        let fail_slow = eval
            .evaluate(
                &DynamicMessage::new(prost_protovalidate_types::FieldRules::default().descriptor()),
                &prost_reflect::Value::Bool(false),
                &cfg,
            )
            .expect_err("violations should be returned");
        let Error::Validation(fail_slow) = fail_slow else {
            panic!("expected validation error");
        };
        assert_eq!(fail_slow.len(), 2);

        let fail_fast_cfg = ValidationConfig {
            fail_fast: true,
            ..ValidationConfig::default()
        };
        let fail_fast = eval
            .evaluate(
                &DynamicMessage::new(prost_protovalidate_types::FieldRules::default().descriptor()),
                &prost_reflect::Value::Bool(false),
                &fail_fast_cfg,
            )
            .expect_err("violations should be returned");
        let Error::Validation(fail_fast) = fail_fast else {
            panic!("expected validation error");
        };
        assert_eq!(fail_fast.len(), 1);
    }

    // ---- int() conversions of the cel standard library ----

    #[test]
    fn cel_int_converts_timestamp_to_epoch_seconds() {
        let ctx = build_cel_context(DEFAULT_ITERATION_LIMIT);
        let program =
            Program::compile("int(timestamp('2023-01-01T00:00:00Z'))").expect("should compile");
        let result = program.execute(&ctx).expect("should execute");
        assert_eq!(result, CelValue::Int(1_672_531_200));
    }

    #[test]
    fn cel_int_converts_string_to_int() {
        let ctx = build_cel_context(DEFAULT_ITERATION_LIMIT);
        let program = Program::compile("int('42')").expect("should compile");
        let result = program.execute(&ctx).expect("should execute");
        assert_eq!(result, CelValue::Int(42));
    }

    #[test]
    fn cel_int_converts_negative_string() {
        let ctx = build_cel_context(DEFAULT_ITERATION_LIMIT);
        let program = Program::compile("int('-100')").expect("should compile");
        let result = program.execute(&ctx).expect("should execute");
        assert_eq!(result, CelValue::Int(-100));
    }

    #[test]
    fn cel_int_truncates_float() {
        let ctx = build_cel_context(DEFAULT_ITERATION_LIMIT);
        let program = Program::compile("int(3.9)").expect("should compile");
        let result = program.execute(&ctx).expect("should execute");
        assert_eq!(result, CelValue::Int(3));
    }

    #[test]
    fn cel_int_passes_through_int() {
        let ctx = build_cel_context(DEFAULT_ITERATION_LIMIT);
        let program = Program::compile("int(7)").expect("should compile");
        let result = program.execute(&ctx).expect("should execute");
        assert_eq!(result, CelValue::Int(7));
    }

    #[test]
    fn cel_int_converts_uint_to_int() {
        let ctx = build_cel_context(DEFAULT_ITERATION_LIMIT);
        let program = Program::compile("int(uint(5))").expect("should compile");
        let result = program.execute(&ctx).expect("should execute");
        assert_eq!(result, CelValue::Int(5));
    }

    // ---- presence-aware reflection tests ----
    //
    // The two tests below were originally introduced by PR #7 to demonstrate
    // that `has(this.string)` should return `false` for an unset oneof
    // message member (and `true` once it's set). They are preserved verbatim
    // — under AST-driven asymmetric reflection they still pass, alongside
    // the spec-compliant default-value access exercised by the tests further
    // down.

    #[test]
    fn absent_presence_tracking_fields_are_absent_for_cel_has() {
        let descriptor = prost_protovalidate_types::FieldRules::default().descriptor();
        let message = DynamicMessage::new(descriptor);

        let has_program = Program::compile("has(this.string)").expect("program should compile");
        let presence = collect_has_paths(&has_program, "this");
        let this = reflect_message_to_cel(&message, &presence, &[])
            .expect("message should convert to CEL");
        let mut ctx = build_cel_context(DEFAULT_ITERATION_LIMIT);
        ctx.add_variable_from_value("this", this);
        let has_absent_oneof_message = has_program.execute(&ctx).expect("execution should succeed");
        assert_eq!(has_absent_oneof_message, CelValue::Bool(false));

        let guarded_program = Program::compile("!has(this.string) || this.string.min_len == 1")
            .expect("program should compile");
        let presence = collect_has_paths(&guarded_program, "this");
        let this =
            reflect_message_to_cel(&message, &presence, &[]).expect("message should convert");
        let mut ctx = build_cel_context(DEFAULT_ITERATION_LIMIT);
        ctx.add_variable_from_value("this", this);
        let guarded_absent_oneof_message = guarded_program
            .execute(&ctx)
            .expect("execution should short-circuit instead of reading an absent message");
        assert_eq!(guarded_absent_oneof_message, CelValue::Bool(true));
    }

    #[test]
    fn present_presence_tracking_fields_are_present_for_cel_has() {
        let descriptor = prost_protovalidate_types::FieldRules::default().descriptor();
        let string_field = descriptor
            .get_field_by_name("string")
            .expect("FieldRules should have string rules");
        let string_message = DynamicMessage::new(
            string_field
                .kind()
                .as_message()
                .expect("string rules should be a message")
                .clone(),
        );
        let mut message = DynamicMessage::new(descriptor);
        message.set_field(&string_field, prost_reflect::Value::Message(string_message));

        let program = Program::compile("has(this.string)").expect("program should compile");
        let presence = collect_has_paths(&program, "this");
        let this = reflect_message_to_cel(&message, &presence, &[])
            .expect("message should convert to CEL");
        let mut ctx = build_cel_context(DEFAULT_ITERATION_LIMIT);
        ctx.add_variable_from_value("this", this);
        let has_present_oneof_message = program.execute(&ctx).expect("execution should succeed");
        assert_eq!(has_present_oneof_message, CelValue::Bool(true));
    }

    /// Regression test for the `ignore_proto2 / ignore_proto3 / ignore_editions`
    /// conformance suite. With the outer message field set to an empty
    /// submessage and the inner field being a proto3 `optional` scalar,
    /// direct-access expressions without `has()` guards must see the inner
    /// scalar at its default value rather than erroring with "No such key".
    #[test]
    fn absent_presence_tracked_scalar_inside_present_message_returns_default() {
        let descriptor = prost_protovalidate_types::FieldRules::default().descriptor();
        let string_field = descriptor
            .get_field_by_name("string")
            .expect("FieldRules should have string rules");
        let string_message = DynamicMessage::new(
            string_field
                .kind()
                .as_message()
                .expect("string rules should be a message")
                .clone(),
        );
        let mut message = DynamicMessage::new(descriptor);
        message.set_field(&string_field, prost_reflect::Value::Message(string_message));

        // `suffix` is `optional string suffix = 6;` in StringRules — a
        // presence-tracked scalar. The expression doesn't use `has()`, so the
        // AST walker leaves the path alone and reflection synthesizes the
        // default value `""`.
        let program = Program::compile("this.string.suffix == ''").expect("program should compile");
        let presence = collect_has_paths(&program, "this");
        let this =
            reflect_message_to_cel(&message, &presence, &[]).expect("message should convert");
        let mut ctx = build_cel_context(DEFAULT_ITERATION_LIMIT);
        ctx.add_variable_from_value("this", this);
        let result = program
            .execute(&ctx)
            .expect("absent presence-tracked scalar should resolve to its default, not error");
        assert_eq!(result, CelValue::Bool(true));
    }

    /// Regression test for the `custom_rules / message_expression_embed`
    /// conformance case. An absent presence-tracked **message** field that's
    /// accessed via chained selectors (without a `has()` guard) must
    /// synthesize a shallow default-populated map so the chained scalar
    /// access returns the scalar's default value.
    #[test]
    fn absent_message_field_chained_access_returns_default() {
        let descriptor = prost_protovalidate_types::FieldRules::default().descriptor();
        let message = DynamicMessage::new(descriptor);

        // `this.string` is absent (the oneof is unset). `this.string.suffix`
        // is a chained scalar selector. Without `has()` it must read as the
        // scalar default.
        let program = Program::compile("this.string.suffix == ''").expect("program should compile");
        let presence = collect_has_paths(&program, "this");
        let this =
            reflect_message_to_cel(&message, &presence, &[]).expect("message should convert");
        let mut ctx = build_cel_context(DEFAULT_ITERATION_LIMIT);
        ctx.add_variable_from_value("this", this);
        let result = program
            .execute(&ctx)
            .expect("chained access on absent presence-tracked message should resolve to default");
        assert_eq!(result, CelValue::Bool(true));
    }

    /// Unit test for the AST walker itself: verify it correctly extracts
    /// `has()` paths for the relevant top-level bindings while ignoring
    /// comprehension-local iter variables and other-binding accesses.
    #[test]
    fn ast_walker_collects_has_paths_for_known_bindings() {
        let p1 = Program::compile("has(this.x)").expect("compile");
        let paths = collect_has_paths(&p1, "this");
        assert!(paths.contains(&vec!["x".to_string()]));
        assert_eq!(paths.len(), 1);

        let p2 = Program::compile("has(this.x.y)").expect("compile");
        let paths = collect_has_paths(&p2, "this");
        assert!(paths.contains(&vec!["x".to_string(), "y".to_string()]));

        // `has(rules.lt)` registers only under the `rules` binding.
        let p3 = Program::compile("has(rules.lt)").expect("compile");
        assert!(collect_has_paths(&p3, "rules").contains(&vec!["lt".to_string()]));
        assert!(collect_has_paths(&p3, "this").is_empty());

        // Comprehension-local `item.x` must not count under the outer `this`
        // binding — the operand chain bottoms out at `Ident("item")`, not
        // `Ident("this")`.
        let p4 = Program::compile("this.list.exists(item, has(item.x))").expect("compile");
        assert!(collect_has_paths(&p4, "this").is_empty());

        // Index operands are skipped: list elements and map values share
        // their parent's path when reflected.
        let p5 = Program::compile("has(this.items[0].x)").expect("compile");
        assert!(
            collect_has_paths(&p5, "this").contains(&vec!["items".to_string(), "x".to_string()])
        );

        let p6 = Program::compile("has(this.m['k'].a.b)").expect("compile");
        assert!(collect_has_paths(&p6, "this").contains(&vec![
            "m".to_string(),
            "a".to_string(),
            "b".to_string()
        ]));

        let p7 = Program::compile("has(this[0].x)").expect("compile");
        assert!(collect_has_paths(&p7, "this").contains(&vec!["x".to_string()]));

        // An index rooted at a non-binding expression is still ignored.
        let p8 = Program::compile("has([this][0].x)").expect("compile");
        assert!(collect_has_paths(&p8, "this").is_empty());
    }

    #[test]
    fn has_through_list_index_reports_absent_element_field() {
        let descriptor = prost_protovalidate_types::FieldRules::default().descriptor();
        let cel_field = descriptor
            .get_field_by_name("cel")
            .expect("FieldRules should have cel rules");
        let rule = prost_protovalidate_types::Rule {
            expression: Some("true".to_string()),
            ..prost_protovalidate_types::Rule::default()
        };
        let mut message = DynamicMessage::new(descriptor);
        message.set_field(
            &cel_field,
            prost_reflect::Value::List(vec![prost_reflect::Value::Message(
                rule.transcode_to_dynamic(),
            )]),
        );

        let program = Program::compile("!has(this.cel[0].id) && has(this.cel[0].expression)")
            .expect("program should compile");
        let presence = collect_has_paths(&program, "this");
        let this =
            reflect_message_to_cel(&message, &presence, &[]).expect("message should convert");
        let mut ctx = build_cel_context(DEFAULT_ITERATION_LIMIT);
        ctx.add_variable_from_value("this", this);
        let result = program.execute(&ctx).expect("execution should succeed");
        assert_eq!(result, CelValue::Bool(true));
    }

    /// The reference implementation enables the CEL strings extension.
    #[test]
    fn strings_extension_is_declared() {
        let ctx = build_cel_context(DEFAULT_ITERATION_LIMIT);
        for expression in [
            "'AbC'.lowerAscii() == 'abc'",
            "'AbC'.upperAscii() == 'ABC'",
            "' a '.trim() == 'a'",
            "'aa'.replace('a', 'b') == 'bb'",
            "'a,b'.split(',') == ['a', 'b']",
            "'abc'.substring(1) == 'bc'",
            "'abc'.charAt(1) == 'b'",
            "'abcb'.indexOf('b') == 1",
            "'abcb'.lastIndexOf('b') == 3",
            "['a', 'b'].join(',') == 'a,b'",
            "'abc'.reverse() == 'cba'",
            "strings.quote('a') == '\"a\"'",
            "'%s is %d'.format(['x', 1]) == 'x is 1'",
        ] {
            let program = Program::compile(expression).expect("expression parses");
            assert_eq!(
                program.execute(&ctx),
                Ok(CelValue::Bool(true)),
                "{expression}"
            );
        }
    }

    /// Four elements cost 4 outer and 4 * 4 inner iterations.
    #[test]
    fn iteration_limit_bounds_a_rule_evaluation() {
        let program = rule_program(
            "this.map(x, this.map(y, y)).size() == 4",
            None,
            CelViolationMode::Field,
        );
        let list = prost_reflect::Value::List((0..4).map(prost_reflect::Value::I32).collect());
        let with_limit = |limit| ValidationConfig {
            cel_context: cel_context(NonZeroU64::new(limit)),
            ..ValidationConfig::default()
        };

        match program.evaluate_value_with_this(&list, &with_limit(19)) {
            Err(Error::LimitExceeded(err)) => {
                assert!(err.cause.contains("limit of 19"), "{}", err.cause);
            }
            other => panic!("expected a limit error, got {other:?}"),
        }
        for cfg in [with_limit(20), with_limit(0), ValidationConfig::default()] {
            assert!(matches!(
                program.evaluate_value_with_this(&list, &cfg),
                Ok(None)
            ));
        }
    }

    /// Upstream builds the default message with Go's `%q`.
    #[test]
    fn default_message_quotes_the_expression_as_go_does() {
        for (text, quoted) in [
            ("this > 0", r#""this > 0""#),
            ("this == \"a\\b\"", r#""this == \"a\\b\"""#),
            ("'\u{1}' == ''", r#""'\x01' == ''""#),
            ("'\t\n\u{7}\u{b}\u{7f}'", r#""'\t\n\a\v\x7f'""#),
            ("'é\u{301}€😀'", "\"'é\u{301}€😀'\""),
            ("'\u{a0}\u{ad}\u{200b}'", r#""'\u00a0\u00ad\u200b'""#),
            ("'\u{e0001}'", r#""'\U000e0001'""#),
        ] {
            assert_eq!(go_quote(text), quoted, "{text:?}");
        }
    }

    /// A negative `Duration` has negative `seconds` and `nanos`.
    #[test]
    fn duration_converts_with_its_sign() {
        let descriptor = prost_reflect::DescriptorPool::global()
            .get_message_by_name("google.protobuf.Duration")
            .expect("well-known type");
        for (seconds, nanos, millis) in [
            (-1, -500_000_000, -1500),
            (0, -500_000_000, -500),
            (2, 500_000_000, 2500),
        ] {
            let mut message = DynamicMessage::new(descriptor.clone());
            message.set_field_by_name("seconds", prost_reflect::Value::I64(seconds));
            message.set_field_by_name("nanos", prost_reflect::Value::I32(nanos));
            assert_eq!(
                try_unwrap_well_known_message(&message),
                Some(CelValue::Duration(chrono::TimeDelta::milliseconds(millis))),
            );
        }
    }
}
