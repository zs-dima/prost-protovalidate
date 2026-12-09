//! Enum value names in CEL rules.
//!
//! CEL defines a qualified enum value name (`pkg.Enum.VALUE`) as an int
//! constant. These tests drive message, field and predefined rules that name
//! one through a `Validator`.

#![cfg(feature = "cel")]

use std::fs;
use std::path::PathBuf;

use prost_protovalidate::{Error, Validator, ValidatorOption, Violation};
use prost_reflect::{DescriptorPool, DynamicMessage, Value};

/// A package named like the `rules` variable of predefined rules.
const LEVELS: &str = r#"syntax = "proto2";
package rules.v1;

enum Level {
  LEVEL_UNSPECIFIED = 0;
  LEVEL_HIGH = 2;
}
"#;

const FIXTURE: &str = r#"syntax = "proto2";
package enumnames.v1;
import "buf/validate/validate.proto";
import "levels.proto";

enum Format {
  FORMAT_UNSPECIFIED = 0;
  FORMAT_CUSTOM = 1;
  FORMAT_ZALANDO = 4;
}

enum Mode {
  MODE_UNSPECIFIED = 0;
  MODE_STRICT = 2;
}

message Outer {
  enum Inner {
    INNER_UNSPECIFIED = 0;
    INNER_ON = 7;
  }
}

extend buf.validate.Int32Rules {
  optional bool not_zalando = 1001 [(buf.validate.predefined).cel = {
    id: "int32.not_zalando",
    message: "m",
    expression: "this != enumnames.v1.Format.FORMAT_ZALANDO"
  }];
  optional bool not_high = 1002 [(buf.validate.predefined).cel = {
    id: "int32.not_high",
    message: "m",
    expression: "!rule || !has(rules.gt) || this != rules.v1.Level.LEVEL_HIGH"
  }];
}

message Database {
  option (buf.validate.message).cel = {
    id: "database.zalando_requires_host",
    message: "m",
    expression: "this.format != enumnames.v1.Format.FORMAT_ZALANDO || has(this.host)"
  };

  optional Format format = 1;
  optional string host = 2;
}

message FieldRule {
  optional Format format = 1 [(buf.validate.field).cel = {
    id: "field.not_unspecified",
    message: "m",
    expression: "this != enumnames.v1.Format.FORMAT_UNSPECIFIED"
  }];
}

message Combined {
  option (buf.validate.message).cel = {
    id: "combined.custom_requires_strict_on",
    message: "m",
    expression: "this.format != enumnames.v1.Format.FORMAT_CUSTOM || (this.mode == enumnames.v1.Mode.MODE_STRICT && this.inner == enumnames.v1.Outer.Inner.INNER_ON)"
  };

  optional Format format = 1;
  optional Mode mode = 2;
  optional Outer.Inner inner = 3;
}

message Predefined {
  optional int32 code = 1 [(buf.validate.field).int32 = { [enumnames.v1.not_zalando]: true }];
  optional int32 level = 2 [(buf.validate.field).int32 = { gt: 0, [enumnames.v1.not_high]: true }];
}

message UnknownValue {
  option (buf.validate.message).cel = {
    id: "unknown.value",
    message: "m",
    expression: "this.format != enumnames.v1.Format.FORMAT_MISSING"
  };

  optional Format format = 1;
}

message LeadingDot {
  option (buf.validate.message).cel = {
    id: "leading.dot",
    message: "m",
    expression: "this.format != .enumnames.v1.Format.FORMAT_ZALANDO"
  };

  optional Format format = 1;
}
"#;

fn descriptor_set() -> Vec<u8> {
    let temp = tempfile::tempdir().expect("temp dir");
    let proto_dir = temp.path().join("proto");
    let out_dir = temp.path().join("out");
    fs::create_dir_all(&proto_dir).expect("proto dir");
    fs::create_dir_all(&out_dir).expect("out dir");
    let fixture = proto_dir.join("enumnames.proto");
    fs::write(&fixture, FIXTURE).expect("fixture is written");
    fs::write(proto_dir.join("levels.proto"), LEVELS).expect("levels are written");
    let descriptor_path = out_dir.join("file_descriptor_set.bin");
    let validate_proto_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("prost-protovalidate-types")
        .join("proto");
    prost_build::Config::new()
        .out_dir(&out_dir)
        .file_descriptor_set_path(&descriptor_path)
        .compile_protos(
            &[fixture.to_string_lossy().as_ref()],
            &[
                proto_dir.to_string_lossy().as_ref(),
                validate_proto_dir.to_string_lossy().as_ref(),
            ],
        )
        .expect("fixture compiles");
    fs::read(&descriptor_path).expect("descriptor set is read")
}

/// Validates an `enumnames.v1.<name>` message with `fields` set.
fn validate(name: &str, fields: &[(&str, Value)]) -> Result<(), Error> {
    let bytes = descriptor_set();
    let pool = DescriptorPool::decode(bytes.as_slice()).expect("descriptor set decodes");
    let mut message = DynamicMessage::new(
        pool.get_message_by_name(&format!("enumnames.v1.{name}"))
            .expect("fixture message exists"),
    );
    for (field, value) in fields {
        message.set_field_by_name(field, value.clone());
    }
    Validator::with_options(&[ValidatorOption::AdditionalDescriptorSetBytes(bytes)])
        .validate(&message)
}

fn assert_violation(result: Result<(), Error>, rule_id: &str) {
    match result {
        Err(Error::Validation(error)) => {
            let ids: Vec<&str> = error.violations().iter().map(Violation::rule_id).collect();
            assert_eq!(ids, [rule_id]);
        }
        other => panic!("expected a `{rule_id}` violation, got {other:?}"),
    }
}

fn assert_valid(result: &Result<(), Error>) {
    assert!(result.is_ok(), "{result:?}");
}

#[test]
fn message_rule_compares_with_an_enum_value_name() {
    let zalando = ("format", Value::EnumNumber(4));
    assert_violation(
        validate("Database", std::slice::from_ref(&zalando)),
        "database.zalando_requires_host",
    );
    let host = ("host", Value::String("db".to_string()));
    assert_valid(&validate("Database", &[zalando, host]));
    assert_valid(&validate("Database", &[("format", Value::EnumNumber(1))]));
}

#[test]
fn field_rule_compares_with_an_enum_value_name() {
    assert_violation(
        validate("FieldRule", &[("format", Value::EnumNumber(0))]),
        "field.not_unspecified",
    );
    assert_valid(&validate("FieldRule", &[("format", Value::EnumNumber(1))]));
}

#[test]
fn several_enums_and_a_nested_enum_resolve_in_one_rule() {
    let custom = ("format", Value::EnumNumber(1));
    let strict = ("mode", Value::EnumNumber(2));
    assert_violation(
        validate("Combined", &[custom.clone(), strict.clone()]),
        "combined.custom_requires_strict_on",
    );
    let on = ("inner", Value::EnumNumber(7));
    assert_valid(&validate("Combined", &[custom, strict, on]));
}

#[test]
fn predefined_rule_compares_with_an_enum_value_name() {
    assert_violation(
        validate("Predefined", &[("code", Value::I32(4))]),
        "int32.not_zalando",
    );
    assert_valid(&validate("Predefined", &[("code", Value::I32(1))]));
}

/// `rules.v1.Level.LEVEL_HIGH` is the enum value, not a field of the
/// `rules` variable, which the same rule reads as well.
#[test]
fn an_enum_value_name_wins_over_a_variable_of_its_first_segment() {
    assert_violation(
        validate("Predefined", &[("level", Value::I32(2))]),
        "int32.not_high",
    );
    assert_valid(&validate("Predefined", &[("level", Value::I32(1))]));
}

/// A name the descriptor pool does not define stays an undeclared reference,
/// and so does a name with a leading dot: `cel` looks an absolute name up
/// outside the scope an evaluation binds its variables in.
#[test]
fn other_names_stay_undeclared_references() {
    for name in ["UnknownValue", "LeadingDot"] {
        match validate(name, &[]) {
            Err(Error::Runtime(error)) => {
                assert!(
                    error.cause.contains("Undeclared reference"),
                    "{name}: {error}"
                );
            }
            other => panic!("{name}: expected a runtime error, got {other:?}"),
        }
    }
}
