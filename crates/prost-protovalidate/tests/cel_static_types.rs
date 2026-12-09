//! Static types the builder hands to the CEL checker.
//!
//! The checker rejects a field selection and a member call only where the
//! type of the operand is certain. These tests drive it through a
//! `Validator`: rules on repeated fields, maps, their elements, wrappers and
//! well-known types must compile and evaluate, and a type error must be a
//! `CompilationError` for field, element, message and predefined rules alike.

#![cfg(feature = "cel")]

use std::fs;
use std::path::PathBuf;

use prost_protovalidate::{Error, Validator, ValidatorOption, Violation};
use prost_reflect::{DescriptorPool, DynamicMessage, MapKey, Value};

const FIXTURE: &str = r#"syntax = "proto2";
package statictypes;
import "buf/validate/validate.proto";
import "google/protobuf/duration.proto";
import "google/protobuf/wrappers.proto";

extend buf.validate.Int32Rules {
  optional bool starts_with_a = 1001 [(buf.validate.predefined).cel = {
    id: "int32.starts_with_a",
    message: "m",
    expression: "this.startsWith('a')"
  }];
}

message Inner {
  optional string name = 1;
}

message Valid {
  option (buf.validate.message).cel = {
    id: "valid.message",
    message: "m",
    expression: "this.inner.name.size() < 10 && has(this.wrapped)"
  };

  repeated int32 numbers = 1 [(buf.validate.field).cel = {
    id: "valid.numbers",
    message: "m",
    expression: "this.size() < 10 && this.all(x, x >= 0)"
  }];
  repeated string names = 2 [
    (buf.validate.field).cel = {
      id: "valid.names",
      message: "m",
      expression: "this.join(',').size() < 100"
    },
    (buf.validate.field).repeated.items.cel = {
      id: "valid.names.item",
      message: "m",
      expression: "this.startsWith('a')"
    }
  ];
  map<string, int32> counts = 3 [
    (buf.validate.field).cel = {
      id: "valid.counts",
      message: "m",
      expression: "this.size() < 10"
    },
    (buf.validate.field).map.keys.cel = {
      id: "valid.counts.key",
      message: "m",
      expression: "this.startsWith('k')"
    },
    (buf.validate.field).map.values.cel = {
      id: "valid.counts.value",
      message: "m",
      expression: "this >= 0"
    }
  ];
  optional google.protobuf.StringValue wrapped = 4 [(buf.validate.field).cel = {
    id: "valid.wrapped",
    message: "m",
    expression: "this.startsWith('w')"
  }];
  optional google.protobuf.Duration timeout = 5 [(buf.validate.field).cel = {
    id: "valid.timeout",
    message: "m",
    expression: "this >= duration('0s')"
  }];
  optional Inner inner = 6 [(buf.validate.field).cel = {
    id: "valid.inner",
    message: "m",
    expression: "this.name.startsWith('i')"
  }];
}

message ItemCall {
  repeated int32 numbers = 1 [(buf.validate.field).repeated.items.cel = {
    id: "item.call",
    message: "m",
    expression: "this.startsWith('a')"
  }];
}

message MapValueCall {
  map<string, int32> counts = 1 [(buf.validate.field).map.values.cel = {
    id: "value.call",
    message: "m",
    expression: "this.startsWith('a')"
  }];
}

message FieldSelect {
  optional Inner inner = 1 [(buf.validate.field).cel = {
    id: "field.select",
    message: "m",
    expression: "this.nope == ''"
  }];
}

message MessageSelect {
  option (buf.validate.message).cel = {
    id: "message.select",
    message: "m",
    expression: "this.nope == 1"
  };

  optional int32 value = 1;
}

message Predefined {
  optional int32 value = 1 [(buf.validate.field).int32 = { [statictypes.starts_with_a]: true }];
}
"#;

fn descriptor_set() -> Vec<u8> {
    let temp = tempfile::tempdir().expect("temp dir");
    let proto_dir = temp.path().join("proto");
    let out_dir = temp.path().join("out");
    fs::create_dir_all(&proto_dir).expect("proto dir");
    fs::create_dir_all(&out_dir).expect("out dir");
    let fixture = proto_dir.join("statictypes.proto");
    fs::write(&fixture, FIXTURE).expect("fixture is written");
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

fn message(pool: &DescriptorPool, name: &str) -> DynamicMessage {
    DynamicMessage::new(
        pool.get_message_by_name(&format!("statictypes.{name}"))
            .expect("fixture message exists"),
    )
}

#[test]
fn rules_on_containers_and_well_known_types_compile_and_evaluate() {
    let bytes = descriptor_set();
    let pool = DescriptorPool::decode(bytes.as_slice()).expect("descriptor set decodes");
    let validator =
        Validator::with_options(&[ValidatorOption::AdditionalDescriptorSetBytes(bytes)]);

    let mut inner = message(&pool, "Inner");
    inner.set_field_by_name("name", Value::String("i".to_string()));
    let mut wrapped = DynamicMessage::new(
        pool.get_message_by_name("google.protobuf.StringValue")
            .expect("well-known type"),
    );
    wrapped.set_field_by_name("value", Value::String("w".to_string()));
    let mut timeout = DynamicMessage::new(
        pool.get_message_by_name("google.protobuf.Duration")
            .expect("well-known type"),
    );
    timeout.set_field_by_name("seconds", Value::I64(1));

    let mut valid = message(&pool, "Valid");
    valid.set_field_by_name("numbers", Value::List(vec![Value::I32(1), Value::I32(2)]));
    valid.set_field_by_name(
        "names",
        Value::List(vec![
            Value::String("a".to_string()),
            Value::String("ab".to_string()),
        ]),
    );
    valid.set_field_by_name(
        "counts",
        Value::Map([(MapKey::String("k1".to_string()), Value::I32(1))].into()),
    );
    valid.set_field_by_name("wrapped", Value::Message(wrapped));
    valid.set_field_by_name("timeout", Value::Message(timeout));
    valid.set_field_by_name("inner", Value::Message(inner));

    let result = validator.validate(&valid);
    assert!(result.is_ok(), "{result:?}");

    // The rules are evaluated, not skipped: an element that breaks one is
    // reported.
    valid.set_field_by_name("names", Value::List(vec![Value::String("b".to_string())]));
    match validator.validate(&valid) {
        Err(Error::Validation(error)) => {
            let ids: Vec<&str> = error.violations().iter().map(Violation::rule_id).collect();
            assert_eq!(ids, ["valid.names.item"]);
        }
        other => panic!("expected one violation, got {other:?}"),
    }
}

#[test]
fn type_errors_are_compilation_errors_at_every_rule_level() {
    let bytes = descriptor_set();
    let pool = DescriptorPool::decode(bytes.as_slice()).expect("descriptor set decodes");
    let validator =
        Validator::with_options(&[ValidatorOption::AdditionalDescriptorSetBytes(bytes)]);

    for (name, cause) in [
        ("ItemCall", "no matching overload for `startsWith`"),
        ("MapValueCall", "no matching overload for `startsWith`"),
        ("FieldSelect", "undefined field `nope`"),
        ("MessageSelect", "undefined field `nope`"),
        ("Predefined", "no matching overload for `startsWith`"),
    ] {
        match validator.validate(&message(&pool, name)) {
            Err(Error::Compilation(error)) => {
                assert!(error.cause.contains(cause), "{name}: {}", error.cause);
            }
            other => panic!("{name}: expected a compilation error, got {other:?}"),
        }
    }
}
