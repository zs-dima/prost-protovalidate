//! Cases the protovalidate v1.3.0 conformance corpus added, run through the
//! buffa-generated validators with their expected rule ids. The conformance
//! harness exercises the runtime engine only.

use pretty_assertions::assert_eq;
use prost_protovalidate::{Validate, ValidationError};
use prost_protovalidate_tests_buffa::parity;

/// Sorted rule ids of the violations, empty when validation passed.
fn rule_ids(result: Result<(), ValidationError>) -> Vec<String> {
    let mut ids: Vec<String> = result.err().map_or_else(Vec::new, |err| {
        err.violations()
            .iter()
            .map(|violation| violation.rule_id().to_string())
            .collect()
    });
    ids.sort();
    ids
}

fn valid_string_well_known() -> parity::StringWellKnown {
    parity::StringWellKnown {
        hostname: "example.com".to_string(),
        ipv4: "192.0.2.1".to_string(),
        ipv6: "2001:db8::1".to_string(),
        uri: "https://example.com/path".to_string(),
        uuid: "550e8400-e29b-41d4-a716-446655440000".to_string(),
        ulid: "01ARZ3NDEKTSV4RRFFQ69G5FAV".to_string(),
        // Every non-alphanumeric RFC 7230 token character.
        header_name: "aZ09!#$%&'*+-.^_`|~".to_string(),
        ..Default::default()
    }
}

fn valid_bytes_rule_matrix() -> parity::BytesRuleMatrix {
    parity::BytesRuleMatrix {
        exact_len: b"abc".to_vec(),
        min_len: b"ab".to_vec(),
        max_len: b"abc".to_vec(),
        with_prefix: vec![0x01, 0x02, 0x10],
        with_suffix: vec![0x10, 0xff, 0xfe],
        with_sub: b"xabcy".to_vec(),
        pattern: b"12345".to_vec(),
        from_list: b"yes".to_vec(),
        not_in_list: b"fine".to_vec(),
        ..Default::default()
    }
}

/// Hostname of exactly `len` characters, built from maximum-length labels.
fn hostname_of_len(len: usize) -> String {
    assert!(len > 3 * 64, "needs three full labels plus a tail");
    let tail = "a".repeat(len - 3 * 64);
    format!("{0}.{0}.{0}.{tail}", "a".repeat(63))
}

#[test]
fn fixtures_are_valid() {
    assert_eq!(
        rule_ids(valid_string_well_known().validate()),
        Vec::<String>::new()
    );
    assert_eq!(
        rule_ids(valid_bytes_rule_matrix().validate()),
        Vec::<String>::new()
    );
}

#[test]
fn pattern_matches_anywhere_in_the_value() {
    for value in ["ab", "  a  "] {
        let msg = parity::PatternUnanchored {
            text: value.to_string(),
            raw: value.as_bytes().to_vec(),
            ..Default::default()
        };
        assert_eq!(rule_ids(msg.validate()), Vec::<String>::new(), "{value:?}");
    }

    let msg = parity::PatternUnanchored {
        text: " ".to_string(),
        raw: b" ".to_vec(),
        ..Default::default()
    };
    assert_eq!(
        rule_ids(msg.validate()),
        ["bytes.pattern", "string.pattern"]
    );
}

#[test]
fn strict_header_name_rejects_comma() {
    let msg = parity::StringWellKnown {
        header_name: "foo,bar".to_string(),
        ..valid_string_well_known()
    };
    assert_eq!(
        rule_ids(msg.validate()),
        ["string.well_known_regex.header_name"]
    );
}

#[test]
fn hostname_length_limit_excludes_trailing_dot() {
    let at_limit = parity::StringWellKnown {
        hostname: format!("{}.", hostname_of_len(253)),
        ..valid_string_well_known()
    };
    assert_eq!(rule_ids(at_limit.validate()), Vec::<String>::new());

    let over_limit = parity::StringWellKnown {
        hostname: format!("{}.", hostname_of_len(254)),
        ..valid_string_well_known()
    };
    assert_eq!(rule_ids(over_limit.validate()), ["string.hostname"]);
}

#[test]
fn bytes_affix_rules_reject_empty_value() {
    let msg = parity::BytesRuleMatrix {
        with_prefix: Vec::new(),
        with_suffix: Vec::new(),
        with_sub: Vec::new(),
        ..valid_bytes_rule_matrix()
    };
    assert_eq!(
        rule_ids(msg.validate()),
        ["bytes.contains", "bytes.prefix", "bytes.suffix"]
    );
}

#[test]
fn bytes_affix_rules_accept_embedded_nul() {
    let msg = parity::BytesRuleMatrix {
        with_prefix: vec![0x01, 0x02, 0x00, 0x10],
        with_suffix: vec![0x10, 0x00, 0xff, 0xfe],
        with_sub: vec![b'x', 0x00, b'a', b'b', 0x00, b'y'],
        ..valid_bytes_rule_matrix()
    };
    assert_eq!(rule_ids(msg.validate()), Vec::<String>::new());
}
