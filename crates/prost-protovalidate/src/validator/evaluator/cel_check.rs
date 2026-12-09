//! Static checks on parsed CEL rules.
//!
//! The `cel` crate has no type checker, so an expression that can never
//! evaluate is otherwise reported only when it runs. This module rejects two
//! such classes when the rule is compiled, as CEL type checking does:
//! selecting a field the operand's message type does not define, and calling
//! a function on a receiver whose scalar type it does not accept.
//!
//! Types are tracked only where they are certain. Everything else — `dyn()`,
//! lists, maps, well-known types, comprehension variables, call results — is
//! [`StaticType::Dyn`] and is not checked.
//!
//! Which receivers a function accepts is read from the member overloads the
//! environment declares, so the check follows the declarations. A function
//! without member overloads there (`unique`, `getField`) is not checked.

use cel::Env;
use cel::common::ast::{EntryExpr, Expr, IdedExpr, LiteralValue};
use cel::common::types::{CelBool, CelBytes, CelDouble, CelInt, CelString, CelUInt};
use cel::common::value::Val;
use prost_reflect::{FieldDescriptor, Kind, MessageDescriptor};

/// The statically known type of a CEL expression.
#[derive(Debug, Clone)]
pub(crate) enum StaticType {
    /// Unknown or not tracked.
    Dyn,
    /// A protobuf message exposed to CEL field by field.
    Message(MessageDescriptor),
    Scalar(Scalar),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Scalar {
    Bool,
    Int,
    Uint,
    Double,
    String,
    Bytes,
}

impl Scalar {
    /// A value of the type: overload parameters are matched against values.
    fn sample(self) -> Box<dyn Val> {
        match self {
            Self::Bool => Box::new(CelBool::from(false)),
            Self::Int => Box::new(CelInt::from(0)),
            Self::Uint => Box::new(CelUInt::from(0)),
            Self::Double => Box::new(CelDouble::from(0.0)),
            Self::String => Box::new(CelString::from("")),
            Self::Bytes => Box::new(CelBytes::from(Vec::new())),
        }
    }
}

impl StaticType {
    /// The type of `this` in a message-level rule.
    pub(crate) fn of_message(message: &MessageDescriptor) -> Self {
        // Well-known types reach CEL as native values (timestamp, duration,
        // unwrapped scalars, JSON values), not as messages.
        if message.package_name() == "google.protobuf" {
            Self::Dyn
        } else {
            Self::Message(message.clone())
        }
    }

    /// The type of `this` in a field-level rule. `element` selects the rules
    /// of `repeated.items`, `map.keys` or `map.values`, where `field` is the
    /// repeated field or the map entry's key or value field.
    pub(crate) fn of_field_value(field: &FieldDescriptor, element: bool) -> Self {
        if field.is_map() || (field.is_list() && !element) {
            Self::Dyn
        } else {
            Self::of_kind(&field.kind())
        }
    }

    /// The type a field selection yields.
    fn of_field(field: &FieldDescriptor) -> Self {
        if field.is_list() || field.is_map() {
            Self::Dyn
        } else {
            Self::of_kind(&field.kind())
        }
    }

    fn of_kind(kind: &Kind) -> Self {
        match kind {
            Kind::Bool => Self::Scalar(Scalar::Bool),
            Kind::Int32
            | Kind::Int64
            | Kind::Sint32
            | Kind::Sint64
            | Kind::Sfixed32
            | Kind::Sfixed64
            | Kind::Enum(_) => Self::Scalar(Scalar::Int),
            Kind::Uint32 | Kind::Uint64 | Kind::Fixed32 | Kind::Fixed64 => {
                Self::Scalar(Scalar::Uint)
            }
            Kind::Float | Kind::Double => Self::Scalar(Scalar::Double),
            Kind::String => Self::Scalar(Scalar::String),
            Kind::Bytes => Self::Scalar(Scalar::Bytes),
            Kind::Message(message) => Self::of_message(message),
        }
    }
}

/// Whether some member overload of `function` takes `receiver`, as overload
/// dispatch decides it. `None` when the environment declares no member
/// overload of that name.
fn accepts_receiver(env: &Env, function: &str, receiver: &dyn Val) -> Option<bool> {
    let mut receivers = env
        .function(function)?
        .overloads()
        .filter(|overload| overload.is_member_function())
        .filter_map(|overload| overload.arg_types().next())
        .peekable();
    receivers.peek()?;
    Some(receivers.any(|parameter| parameter.is_assignable(receiver)))
}

/// Check `expr` with `this` bound to a value of type `this`, against the
/// declarations of `env`. Returns a description of the first definite type
/// error.
pub(crate) fn check(expr: &IdedExpr, this: &StaticType, env: &Env) -> Result<(), String> {
    infer(expr, this, env).map(|_| ())
}

fn infer(ided: &IdedExpr, this: &StaticType, env: &Env) -> Result<StaticType, String> {
    match &ided.expr {
        Expr::Ident(name) if name == "this" => Ok(this.clone()),
        Expr::Literal(literal) => Ok(match literal {
            LiteralValue::Boolean(_) => StaticType::Scalar(Scalar::Bool),
            LiteralValue::Bytes(_) => StaticType::Scalar(Scalar::Bytes),
            LiteralValue::Double(_) => StaticType::Scalar(Scalar::Double),
            LiteralValue::Int(_) => StaticType::Scalar(Scalar::Int),
            LiteralValue::String(_) => StaticType::Scalar(Scalar::String),
            LiteralValue::UInt(_) => StaticType::Scalar(Scalar::Uint),
            LiteralValue::Null => StaticType::Dyn,
        }),
        Expr::Select(select) => {
            let StaticType::Message(message) = infer(&select.operand, this, env)? else {
                return Ok(StaticType::Dyn);
            };
            let Some(field) = message.get_field_by_name(&select.field) else {
                return Err(format!(
                    "undefined field `{}` on message `{}`",
                    select.field,
                    message.full_name()
                ));
            };
            Ok(if select.test {
                StaticType::Scalar(Scalar::Bool)
            } else {
                StaticType::of_field(&field)
            })
        }
        Expr::Call(call) => {
            for arg in &call.args {
                infer(arg, this, env)?;
            }
            if let Some(target) = &call.target {
                if let StaticType::Scalar(receiver) = infer(target, this, env)? {
                    let receiver = receiver.sample();
                    if accepts_receiver(env, &call.func_name, receiver.as_ref()) == Some(false) {
                        return Err(format!(
                            "no matching overload for `{}` on a value of type {}",
                            call.func_name,
                            receiver.get_type().name()
                        ));
                    }
                }
            }
            Ok(StaticType::Dyn)
        }
        Expr::Comprehension(comprehension) => {
            infer(&comprehension.iter_range, this, env)?;
            infer(&comprehension.accu_init, this, env)?;
            // A comprehension variable named `this` hides the bound value.
            let shadowed = [
                Some(&comprehension.iter_var),
                comprehension.iter_var2.as_ref(),
                Some(&comprehension.accu_var),
            ]
            .into_iter()
            .flatten()
            .any(|variable| variable == "this");
            let inner = if shadowed { &StaticType::Dyn } else { this };
            infer(&comprehension.loop_cond, inner, env)?;
            infer(&comprehension.loop_step, inner, env)?;
            infer(&comprehension.result, inner, env)?;
            Ok(StaticType::Dyn)
        }
        Expr::List(list) => {
            for element in &list.elements {
                infer(element, this, env)?;
            }
            Ok(StaticType::Dyn)
        }
        Expr::Map(map) => infer_entries(map.entries.iter().map(|entry| &entry.expr), this, env),
        Expr::Struct(structure) => {
            infer_entries(structure.entries.iter().map(|entry| &entry.expr), this, env)
        }
        Expr::Ident(_) | Expr::Unspecified => Ok(StaticType::Dyn),
    }
}

fn infer_entries<'a>(
    entries: impl Iterator<Item = &'a EntryExpr>,
    this: &StaticType,
    env: &Env,
) -> Result<StaticType, String> {
    for entry in entries {
        match entry {
            EntryExpr::MapEntry(map_entry) => {
                infer(&map_entry.key, this, env)?;
                infer(&map_entry.value, this, env)?;
            }
            EntryExpr::StructField(field) => {
                infer(&field.value, this, env)?;
            }
        }
    }
    Ok(StaticType::Dyn)
}

#[cfg(test)]
mod tests {
    use pretty_assertions::assert_eq;
    use prost_protovalidate_types::DESCRIPTOR_POOL;

    use super::super::cel::DEFAULT_ENV;
    use super::{StaticType, check};

    /// `this` is a `buf.validate.FieldRules`: `required` is a bool, `string`
    /// a `StringRules` message (`pattern` string, `min_len` uint64), `cel` a
    /// repeated message.
    fn check_on_field_rules(expression: &str) -> Result<(), String> {
        let message = DESCRIPTOR_POOL
            .get_message_by_name("buf.validate.FieldRules")
            .expect("FieldRules is in the descriptor pool");
        let program = DEFAULT_ENV.compile(expression).expect("expression parses");
        check(
            program.expression(),
            &StaticType::of_message(&message),
            &DEFAULT_ENV,
        )
    }

    #[test]
    fn accepts_well_typed_expressions() {
        for expression in [
            "this.required",
            "has(this.string)",
            "this.string.pattern.startsWith('a')",
            "this.string.pattern.size() > 0",
            "this.string.min_len > 0u",
            "this.cel.all(rule, rule.id != '')",
            "this.cel.size() > 0",
            "'abc'.matches('a')",
            "1.5.isNan()",
            "b'ab'.startsWith(b'a')",
            "this.string.pattern.isIpPrefix(4, true)",
            "this.cel.unique()",
            "strings.quote(this.string.pattern) != ''",
        ] {
            assert_eq!(check_on_field_rules(expression), Ok(()), "{expression}");
        }
    }

    #[test]
    fn rejects_undefined_fields() {
        assert_eq!(
            check_on_field_rules("this.nope > 0"),
            Err("undefined field `nope` on message `buf.validate.FieldRules`".to_string())
        );
        assert_eq!(
            check_on_field_rules("has(this.string.nope)"),
            Err("undefined field `nope` on message `buf.validate.StringRules`".to_string())
        );
        assert!(check_on_field_rules("[1, 2].exists(x, x > this.nope)").is_err());
    }

    #[test]
    fn rejects_receivers_of_the_wrong_scalar_type() {
        assert_eq!(
            check_on_field_rules("this.string.min_len.startsWith('a')"),
            Err("no matching overload for `startsWith` on a value of type uint".to_string())
        );
        assert_eq!(
            check_on_field_rules("this.required.size() > 0"),
            Err("no matching overload for `size` on a value of type bool".to_string())
        );
        assert!(check_on_field_rules("this.string.pattern.isNan()").is_err());
        assert!(check_on_field_rules("this.string.min_len.isEmail()").is_err());
        assert!(check_on_field_rules("b'ab'.matches('a')").is_err());
    }

    #[test]
    fn leaves_dynamic_values_unchecked() {
        for expression in [
            "dyn(this).nope == 'foo'",
            "dyn(this.required).startsWith('a')",
            "this.cel.all(this, this.nope == 1)",
            "rules.nope == 1",
        ] {
            assert_eq!(check_on_field_rules(expression), Ok(()), "{expression}");
        }
    }

    #[test]
    fn well_known_types_are_dynamic() {
        let timestamp = DESCRIPTOR_POOL
            .get_message_by_name("google.protobuf.Timestamp")
            .expect("Timestamp is in the descriptor pool");
        let program = DEFAULT_ENV
            .compile("this.nope == 1")
            .expect("expression parses");
        assert_eq!(
            check(
                program.expression(),
                &StaticType::of_message(&timestamp),
                &DEFAULT_ENV
            ),
            Ok(())
        );
    }
}
