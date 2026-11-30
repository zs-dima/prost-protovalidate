#![cfg(feature = "cel")]
//! CEL rules that name enum values, such as `pkg.v1.Format.ZALANDO`, resolve
//! them to their numbers, as the CEL spec and protovalidate-go do.

use std::fs;
use std::path::PathBuf;
use std::sync::LazyLock;
use std::time::{SystemTime, UNIX_EPOCH};

use prost_protovalidate::{Error, Validator, ValidatorOption, Violation};
use prost_reflect::{DescriptorPool, DynamicMessage, Value};

const FIXTURE: &str = r#"syntax = "proto2";
package fixture.v1;
import "buf/validate/validate.proto";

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
    expression: "this != fixture.v1.Format.FORMAT_ZALANDO"
  }];
}

message Database {
  optional Format format = 1;
  optional string host = 2;
  option (buf.validate.message).cel = {
    id: "database.zalando_requires_host",
    expression: "this.format != fixture.v1.Format.FORMAT_ZALANDO || has(this.host)"
  };
}

message FieldRule {
  optional Format format = 1 [(buf.validate.field).cel = {
    id: "field.not_unspecified",
    expression: "this != fixture.v1.Format.FORMAT_UNSPECIFIED"
  }];
}

message Combined {
  optional Format format = 1;
  optional Mode mode = 2;
  optional Outer.Inner inner = 3;
  option (buf.validate.message).cel = {
    id: "combined.custom_requires_strict_on",
    expression: "this.format != fixture.v1.Format.FORMAT_CUSTOM || (this.mode == fixture.v1.Mode.MODE_STRICT && this.inner == fixture.v1.Outer.Inner.INNER_ON)"
  };
}

message Predefined {
  optional int32 code = 1 [(buf.validate.field).int32 = { [fixture.v1.not_zalando]: true }];
}

message Unknown {
  optional Format format = 1;
  option (buf.validate.message).cel = {
    id: "unknown.value",
    expression: "this.format != fixture.v1.Format.FORMAT_MISSING"
  };
}
"#;

/// Compiled once: tests run in parallel and would otherwise race on temp dirs.
static DESCRIPTOR_SET: LazyLock<Vec<u8>> = LazyLock::new(compile_fixture);

fn compile_fixture() -> Vec<u8> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock must be after unix epoch")
        .as_nanos();
    let root = std::env::temp_dir().join(format!("ppv-enum-{}-{nanos}", std::process::id()));
    let proto_dir = root.join("proto");
    fs::create_dir_all(&proto_dir).expect("create fixture dir");
    let fixture = proto_dir.join("fixture.proto");
    fs::write(&fixture, FIXTURE).expect("write fixture");
    let validate_dir =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../prost-protovalidate-types/proto");
    let descriptor_path = root.join("fds.bin");

    prost_build::Config::new()
        .out_dir(&root)
        .file_descriptor_set_path(&descriptor_path)
        .compile_protos(&[&fixture], &[&proto_dir, &validate_dir])
        .expect("fixture should compile");
    let bytes = fs::read(&descriptor_path).expect("read descriptor set");
    let _ = fs::remove_dir_all(root);
    bytes
}

/// Validates a `fixture.v1.<message>` with the given fields set.
fn validate(message: &str, fields: &[(&str, Value)]) -> Result<(), Error> {
    let bytes = DESCRIPTOR_SET.clone();
    let pool = DescriptorPool::decode(bytes.as_slice()).expect("descriptor set should decode");
    let descriptor = pool
        .get_message_by_name(&format!("fixture.v1.{message}"))
        .expect("fixture message should exist");
    let mut dynamic = DynamicMessage::new(descriptor);
    for (name, value) in fields {
        dynamic.set_field_by_name(name, value.clone());
    }
    Validator::with_options(&[ValidatorOption::AdditionalDescriptorSetBytes(bytes)])
        .validate(&dynamic)
}

fn assert_violation(result: Result<(), Error>, rule_id: &str) {
    match result {
        Err(Error::Validation(err)) => {
            let ids: Vec<&str> = err.violations().iter().map(Violation::rule_id).collect();
            assert_eq!(ids, [rule_id]);
        }
        other => panic!("expected a `{rule_id}` violation, got {other:?}"),
    }
}

#[test]
fn message_rule_rejects_and_accepts_by_enum_name() {
    let zalando = ("format", Value::EnumNumber(4));
    assert_violation(
        validate("Database", std::slice::from_ref(&zalando)),
        "database.zalando_requires_host",
    );
    let host = ("host", Value::String("db".into()));
    assert!(validate("Database", &[zalando, host]).is_ok());
    assert!(validate("Database", &[("format", Value::EnumNumber(1))]).is_ok());
}

#[test]
fn field_rule_compares_by_enum_name() {
    assert_violation(
        validate("FieldRule", &[("format", Value::EnumNumber(0))]),
        "field.not_unspecified",
    );
    assert!(validate("FieldRule", &[("format", Value::EnumNumber(1))]).is_ok());
}

#[test]
fn enums_sharing_a_root_and_nested_enums_resolve() {
    let custom = ("format", Value::EnumNumber(1));
    let strict = ("mode", Value::EnumNumber(2));
    assert_violation(
        validate("Combined", &[custom.clone(), strict.clone()]),
        "combined.custom_requires_strict_on",
    );
    assert!(
        validate(
            "Combined",
            &[custom, strict, ("inner", Value::EnumNumber(7))]
        )
        .is_ok()
    );
}

#[test]
fn predefined_rule_compares_by_enum_name() {
    assert_violation(
        validate("Predefined", &[("code", Value::I32(4))]),
        "int32.not_zalando",
    );
    assert!(validate("Predefined", &[("code", Value::I32(1))]).is_ok());
}

#[test]
fn a_name_that_is_not_an_enum_value_still_fails() {
    match validate("Unknown", &[]) {
        Err(Error::Runtime(err)) => assert!(err.cause.contains("Undeclared reference"), "{err}"),
        other => panic!("expected a runtime error, got {other:?}"),
    }
}
