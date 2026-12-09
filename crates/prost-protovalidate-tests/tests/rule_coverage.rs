//! Rule coverage gate: every rule field the vendored `buf.validate` schema
//! defines must be set on at least one field of the parity corpus, so the
//! descriptor-driven sweep compares both engines on it. A rule the corpus
//! never uses can differ between the generated validators and the runtime
//! `Validator` without any test noticing.

use std::collections::BTreeSet;

use prost_protovalidate_tests::FILE_DESCRIPTOR_SET_BYTES;
use prost_reflect::{
    DescriptorPool, DynamicMessage, Kind, MessageDescriptor, ReflectMessage, Value,
};

/// Rule fields the parity corpus cannot carry, with the reason.
const EXEMPT: &[(&str, &str)] = &[
    (
        "buf.validate.FieldRules.cel",
        "CEL rules are evaluated by the runtime validator only",
    ),
    (
        "buf.validate.FieldRules.cel_expression",
        "CEL rules are evaluated by the runtime validator only",
    ),
];

/// `example` fields document a rule and are not validated.
fn is_exempt(rule_field: &str) -> bool {
    rule_field.ends_with(".example") || EXEMPT.iter().any(|(name, _)| *name == rule_field)
}

/// Every field of `FieldRules` and of each rule message in its `type` oneof.
fn defined_rule_fields(field_rules: &MessageDescriptor) -> BTreeSet<String> {
    let mut defined = BTreeSet::new();
    for field in field_rules.fields() {
        defined.insert(field.full_name().to_string());
        if is_exempt(field.full_name()) {
            continue;
        }
        if let Kind::Message(rules) = field.kind() {
            if rules.full_name() != field_rules.full_name() {
                defined.extend(rules.fields().map(|rule| rule.full_name().to_string()));
            }
        }
    }
    defined
}

/// Record every set field of a rules message, descending into nested
/// `buf.validate` messages (`repeated.items`, `map.keys`, `map.values`).
fn collect_used(rules: &DynamicMessage, used: &mut BTreeSet<String>) {
    for (field, value) in rules.fields() {
        used.insert(field.full_name().to_string());
        let nested: Vec<&DynamicMessage> = match value {
            Value::Message(message) => vec![message],
            Value::List(items) => items.iter().filter_map(Value::as_message).collect(),
            _ => Vec::new(),
        };
        for message in nested {
            if message.descriptor().package_name() == "buf.validate" {
                collect_used(message, used);
            }
        }
    }
}

#[test]
fn every_rule_field_is_exercised_by_the_parity_corpus() {
    let pool = DescriptorPool::decode(FILE_DESCRIPTOR_SET_BYTES).expect("descriptor set decodes");
    let field_rules = pool
        .get_message_by_name("buf.validate.FieldRules")
        .expect("FieldRules is in the descriptor set");
    let extension = pool
        .get_extension_by_name("buf.validate.field")
        .expect("buf.validate.field is in the descriptor set");

    let mut used = BTreeSet::new();
    for message in pool.all_messages() {
        if message.package_name() != "parity" {
            continue;
        }
        for field in message.fields() {
            let options = field.options();
            if !options.has_extension(&extension) {
                continue;
            }
            if let Some(rules) = options.get_extension(&extension).as_message() {
                collect_used(rules, &mut used);
            }
        }
    }

    let missing: Vec<String> = defined_rule_fields(&field_rules)
        .into_iter()
        .filter(|rule_field| !is_exempt(rule_field) && !used.contains(rule_field))
        .collect();
    assert!(
        missing.is_empty(),
        "rule fields no parity.proto field uses ({}): {missing:#?}",
        missing.len()
    );

    for (name, _) in EXEMPT {
        assert!(
            !used.contains(*name),
            "{name} is exempt but the corpus uses it; drop the exemption"
        );
    }
}
