//! Rule ids and violation message text against the vendored schema.
//!
//! `validate.proto` defines every standard rule as a predefined CEL rule
//! with an id and a message (a `message` field, or string literals with
//! `%s` / `%d` / `%x` placeholders in the expression). The engines implement
//! the rules natively and keep their own copy of that text in `rules_meta`.
//! This test runs the runtime `Validator` over the parity sweep vectors and
//! requires every rule id of the schema to be violated by some vector, and
//! every violation to carry an id the schema defines and a message that fits
//! one of that rule's templates. A placeholder must stand for some text;
//! how it is rendered (`%s` of a float, a timestamp) is not compared: the
//! templates do not fix it.
//!
//! The conformance harness asserts message text for part of its corpus only;
//! the parity sweep compares the engines with each other, not with upstream.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use prost_protovalidate::{Error, Validator};
use prost_protovalidate_tests::sweep::generate_vectors;
use prost_protovalidate_tests::{FILE_DESCRIPTOR_SET_BYTES, PARITY_REGISTRY};
use prost_reflect::{DescriptorPool, Kind};

/// Ids of violations no predefined CEL rule defines; every implementation
/// produces them natively.
const NATIVE_IDS: &[&str] = &[
    "required",
    "message.oneof",
    "enum.defined_only",
    "any.in",
    "any.not_in",
];

static POOL: LazyLock<DescriptorPool> = LazyLock::new(|| {
    DescriptorPool::decode(FILE_DESCRIPTOR_SET_BYTES).expect("embedded descriptor set decodes")
});

/// Message templates of every predefined rule in the schema, keyed by id.
fn upstream_templates() -> BTreeMap<String, Vec<String>> {
    let field_rules = POOL
        .get_message_by_name("buf.validate.FieldRules")
        .expect("FieldRules is in the descriptor set");
    let predefined = POOL
        .get_extension_by_name("buf.validate.predefined")
        .expect("buf.validate.predefined is in the descriptor set");

    let mut templates = BTreeMap::new();
    for type_field in field_rules.fields() {
        let Kind::Message(rules) = type_field.kind() else {
            continue;
        };
        for rule_field in rules.fields() {
            let options = rule_field.options();
            if !options.has_extension(&predefined) {
                continue;
            }
            let extension = options.get_extension(&predefined);
            let Some(cel) = extension
                .as_message()
                .and_then(|message| message.get_field_by_name("cel"))
            else {
                continue;
            };
            for rule in cel.as_list().into_iter().flatten() {
                let Some(rule) = rule.as_message() else {
                    continue;
                };
                let text = |name: &str| {
                    rule.get_field_by_name(name)
                        .and_then(|value| value.as_str().map(str::to_string))
                        .unwrap_or_default()
                };
                let message = text("message");
                let candidates = if message.is_empty() {
                    string_literals(&text("expression"))
                } else {
                    vec![message]
                };
                templates.insert(text("id"), candidates);
            }
        }
    }
    templates
}

/// Non-empty single-quoted string literals of a CEL expression, except the
/// field names passed to `getField`.
fn string_literals(expression: &str) -> Vec<String> {
    let mut literals = Vec::new();
    let mut chars = expression.char_indices();
    while let Some((start, c)) = chars.next() {
        if c != '\'' {
            continue;
        }
        let field_name = expression[..start].ends_with("getField(rules, ");
        let mut chars = chars.by_ref().map(|(_, c)| c);
        let mut literal = String::new();
        while let Some(c) = chars.next() {
            match c {
                '\'' => break,
                '\\' => literal.extend(chars.next()),
                other => literal.push(other),
            }
        }
        if !literal.is_empty() && !field_name {
            literals.push(literal);
        }
    }
    literals
}

/// `text` without its first character.
fn after_one_char(text: &str) -> Option<&str> {
    let first = text.chars().next()?;
    Some(&text[first.len_utf8()..])
}

/// Whether `message` is `template` with each `%s` / `%d` / `%x` placeholder
/// replaced by at least one character.
fn fits_template(message: &str, template: &str) -> bool {
    let mut fragments = Vec::new();
    let mut rest = template;
    while let Some(at) = ["%s", "%d", "%x"]
        .iter()
        .filter_map(|placeholder| rest.find(placeholder))
        .min()
    {
        fragments.push(&rest[..at]);
        rest = &rest[at + 2..];
    }
    fragments.push(rest);

    let Some((first, tail)) = fragments.split_first() else {
        return false;
    };
    let Some(mut remainder) = message.strip_prefix(first) else {
        return false;
    };
    let Some((last, middle)) = tail.split_last() else {
        return remainder.is_empty();
    };
    for fragment in middle {
        let Some(rest) = after_one_char(remainder) else {
            return false;
        };
        let Some(at) = rest.find(fragment) else {
            return false;
        };
        remainder = &rest[at + fragment.len()..];
    }
    after_one_char(remainder).is_some_and(|rest| rest.ends_with(last))
}

#[test]
fn template_matching() {
    assert!(fits_template("must be finite", "must be finite"));
    assert!(fits_template("must be less than 5", "must be less than %s"));
    assert!(fits_template(
        "must be greater than 1 and less than 10",
        "must be greater than %s and less than %s"
    ));
    assert!(!fits_template(
        "value must be less than 5",
        "must be less than %s"
    ));
    assert!(!fits_template(
        "must be less than",
        "must be less than %s and %s"
    ));
    assert!(!fits_template("", "must be finite"));
    assert!(!fits_template("must be less than ", "must be less than %s"));
    assert!(!fits_template(
        "must be greater than  and less than 10",
        "must be greater than %s and less than %s"
    ));
    assert_eq!(
        string_literals("a ? 'must be %s'.format([x]) : ''"),
        ["must be %s"]
    );
    assert_eq!(
        string_literals("this in getField(rules, 'in') ? '' : 'must be in list %s'"),
        ["must be in list %s"]
    );
}

#[test]
fn violations_use_upstream_ids_and_message_templates() {
    let templates = upstream_templates();
    assert!(!templates.is_empty(), "schema yielded no predefined rules");

    let validator = Validator::new();
    // One entry per rule id: the first deviation seen for it.
    let mut problems = BTreeMap::new();
    let mut checked_ids = BTreeSet::new();

    for (full_name, _) in PARITY_REGISTRY {
        let descriptor = POOL
            .get_message_by_name(full_name)
            .unwrap_or_else(|| panic!("`{full_name}` missing from descriptor pool"));
        for (label, vector) in generate_vectors(&descriptor) {
            let Err(Error::Validation(error)) = validator.validate(&vector) else {
                continue;
            };
            for violation in error.violations() {
                let id = violation.rule_id();
                if NATIVE_IDS.contains(&id) {
                    continue;
                }
                let Some(candidates) = templates.get(id) else {
                    problems.entry(id.to_string()).or_insert_with(|| {
                        format!("`{id}` is not defined by the schema ({full_name} [{label}])")
                    });
                    continue;
                };
                checked_ids.insert(id.to_string());
                let message = violation.message();
                if !candidates
                    .iter()
                    .any(|template| fits_template(message, template))
                {
                    problems.entry(id.to_string()).or_insert_with(|| {
                        format!(
                            "`{id}`: message {message:?} fits none of {candidates:?} \
                             ({full_name} [{label}])"
                        )
                    });
                }
            }
        }
    }

    // A rule id no vector violates has had neither its message checked here
    // nor the engines compared on it by the parity sweep. `<type>.example`
    // documents a rule and is never violated.
    let unchecked: Vec<&String> = templates
        .keys()
        .filter(|id| !id.ends_with(".example") && !checked_ids.contains(*id))
        .collect();
    assert!(
        unchecked.is_empty(),
        "rule ids of the schema no sweep vector violates ({}): {unchecked:#?}",
        unchecked.len()
    );
    assert!(
        problems.is_empty(),
        "{} deviation(s) from the schema:\n{}",
        problems.len(),
        problems.into_values().collect::<Vec<_>>().join("\n")
    );
}
