//! Descriptor-based constraint extraction (requires the `reflect` feature).
//!
//! Extension-descriptor statics plus the typed helpers and extension traits
//! for pulling `buf.validate` rules out of `prost-reflect` descriptors.

use std::sync::LazyLock;

use prost::Message;
use prost_reflect::{
    DynamicMessage, ExtensionDescriptor, FieldDescriptor, Kind, MessageDescriptor, OneofDescriptor,
    ReflectMessage, Value,
};

use crate::proto::{DESCRIPTOR_POOL, descriptor_pool_decode_error};
use crate::{
    ConstraintDecodeError, ConstraintDecodeResult, FieldRules, MessageRules, OneofRules,
    PredefinedRules,
};

// buf.validate extensions use field number 1159
static BUF_VALIDATE_MESSAGE: LazyLock<Option<ExtensionDescriptor>> =
    LazyLock::new(|| DESCRIPTOR_POOL.get_extension_by_name("buf.validate.message"));

static BUF_VALIDATE_ONEOF: LazyLock<Option<ExtensionDescriptor>> =
    LazyLock::new(|| DESCRIPTOR_POOL.get_extension_by_name("buf.validate.oneof"));

static BUF_VALIDATE_FIELD: LazyLock<Option<ExtensionDescriptor>> =
    LazyLock::new(|| DESCRIPTOR_POOL.get_extension_by_name("buf.validate.field"));

static BUF_VALIDATE_PREDEFINED: LazyLock<Option<ExtensionDescriptor>> =
    LazyLock::new(|| DESCRIPTOR_POOL.get_extension_by_name("buf.validate.predefined"));

fn decode_extension_constraints<T>(
    options: &DynamicMessage,
    extension_name: &'static str,
    extension: &'static LazyLock<Option<ExtensionDescriptor>>,
) -> ConstraintDecodeResult<T>
where
    T: Message + Default,
{
    let extension = resolve_extension_descriptor(extension_name, extension)?;
    if !options.has_extension(extension) {
        return Ok(None);
    }
    match options.get_extension(extension).as_message() {
        Some(message) => message.transcode_to::<T>().map(Some).map_err(Into::into),
        None => Ok(None),
    }
}

fn resolve_extension_descriptor(
    extension_name: &'static str,
    extension: &'static LazyLock<Option<ExtensionDescriptor>>,
) -> Result<&'static ExtensionDescriptor, ConstraintDecodeError> {
    if let Some(err) = descriptor_pool_decode_error() {
        return Err(ConstraintDecodeError::DescriptorPoolInitialization(
            err.to_string(),
        ));
    }

    extension
        .as_ref()
        .ok_or(ConstraintDecodeError::MissingExtension(extension_name))
}

/// Typed helper for extracting `buf.validate.field` rules from a field descriptor.
///
/// Prefer this API when you need a concrete, non-erased error type.
///
/// # Errors
///
/// Returns an error if the extension value cannot be transcoded to `FieldRules`.
pub fn field_constraints_typed(field: &FieldDescriptor) -> ConstraintDecodeResult<FieldRules> {
    let options = field.options();
    decode_extension_constraints(&options, "buf.validate.field", &BUF_VALIDATE_FIELD)
}

/// Typed helper for extracting `buf.validate.oneof` rules from a oneof descriptor.
///
/// # Errors
///
/// Returns an error if the extension value cannot be transcoded to `OneofRules`.
pub fn oneof_constraints_typed(oneof: &OneofDescriptor) -> ConstraintDecodeResult<OneofRules> {
    let options = oneof.options();
    decode_extension_constraints(&options, "buf.validate.oneof", &BUF_VALIDATE_ONEOF)
}

/// Typed helper for extracting `buf.validate.message` rules from a message descriptor.
///
/// Prefer this API when you need a concrete, non-erased error type.
///
/// # Errors
///
/// Returns an error if the extension value cannot be transcoded to `MessageRules`.
pub fn message_constraints_typed(
    message: &MessageDescriptor,
) -> ConstraintDecodeResult<MessageRules> {
    let options = message.options();
    decode_extension_constraints(&options, "buf.validate.message", &BUF_VALIDATE_MESSAGE)
}

/// Typed helper for extracting `buf.validate.predefined` rules from a field descriptor.
///
/// Prefer this API when you need a concrete, non-erased error type.
///
/// # Errors
///
/// Returns an error if the extension value cannot be transcoded to `PredefinedRules`.
pub fn predefined_constraints_typed(
    field: &FieldDescriptor,
) -> ConstraintDecodeResult<PredefinedRules> {
    let options = field.options();
    decode_extension_constraints(
        &options,
        "buf.validate.predefined",
        &BUF_VALIDATE_PREDEFINED,
    )
}

/// Extension trait for extracting `buf.validate.field` rules from a field descriptor.
pub trait FieldConstraintsExt {
    /// Returns the `FieldRules` for this field, if any.
    ///
    /// # Errors
    ///
    /// Returns an error if the extension value cannot be transcoded to `FieldRules`.
    fn field_constraints(&self) -> ConstraintDecodeResult<FieldRules>;

    /// Returns the real (non-synthetic) oneof containing this field, if any.
    fn real_oneof(&self) -> Option<OneofDescriptor>;

    /// Returns true if this field is proto3 optional (synthetic oneof).
    fn is_optional(&self) -> bool;
}

impl FieldConstraintsExt for FieldDescriptor {
    fn field_constraints(&self) -> ConstraintDecodeResult<FieldRules> {
        field_constraints_typed(self)
    }

    fn real_oneof(&self) -> Option<OneofDescriptor> {
        self.containing_oneof().filter(|o| !o.is_synthetic())
    }

    fn is_optional(&self) -> bool {
        self.containing_oneof().is_some_and(|d| d.is_synthetic())
    }
}

/// Extension trait for extracting `buf.validate.oneof` rules from a oneof descriptor.
pub trait OneofConstraintsExt {
    /// Returns the `OneofRules` for this oneof, if any.
    ///
    /// # Errors
    ///
    /// Returns an error if the extension value cannot be transcoded to `OneofRules`.
    fn oneof_constraints(&self) -> ConstraintDecodeResult<OneofRules>;

    /// Returns true if this oneof requires exactly one field to be set.
    ///
    /// # Errors
    ///
    /// Returns an error if the extension value cannot be transcoded to `OneofRules`.
    fn try_is_required(&self) -> Result<bool, ConstraintDecodeError> {
        Ok(self
            .oneof_constraints()?
            .is_some_and(|rules| rules.required.unwrap_or(false)))
    }
}

impl OneofConstraintsExt for OneofDescriptor {
    fn oneof_constraints(&self) -> ConstraintDecodeResult<OneofRules> {
        oneof_constraints_typed(self)
    }
}

/// Extension trait for extracting `buf.validate.message` rules from a message descriptor.
pub trait MessageConstraintsExt {
    /// Returns the `MessageRules` for this message, if any.
    ///
    /// # Errors
    ///
    /// Returns an error if the extension value cannot be transcoded to `MessageRules`.
    fn message_constraints(&self) -> ConstraintDecodeResult<MessageRules>;
}

impl MessageConstraintsExt for MessageDescriptor {
    fn message_constraints(&self) -> ConstraintDecodeResult<MessageRules> {
        message_constraints_typed(self)
    }
}

/// Extension trait for extracting `buf.validate.predefined` rules from a field descriptor.
pub trait PredefinedConstraintsExt {
    /// Returns the `PredefinedRules` for this field, if any.
    ///
    /// # Errors
    ///
    /// Returns an error if the extension value cannot be transcoded to `PredefinedRules`.
    fn predefined_constraints(&self) -> ConstraintDecodeResult<PredefinedRules>;
}

impl PredefinedConstraintsExt for FieldDescriptor {
    fn predefined_constraints(&self) -> ConstraintDecodeResult<PredefinedRules> {
        predefined_constraints_typed(self)
    }
}

fn dynamic_extension_constraints(
    options: &DynamicMessage,
    extension_name: &'static str,
    extension: &'static LazyLock<Option<ExtensionDescriptor>>,
) -> Option<DynamicMessage> {
    let extension = resolve_extension_descriptor(extension_name, extension).ok()?;
    if !options.has_extension(extension) {
        return None;
    }
    options.get_extension(extension).as_message().cloned()
}

/// Extension trait for extracting the `DynamicMessage` form of field constraints.
/// This is useful for the runtime validator which needs to read rule fields dynamically.
pub trait FieldConstraintsDynExt {
    /// Returns the raw `DynamicMessage` for the `buf.validate.field` extension.
    fn field_constraints_dynamic(&self) -> Option<DynamicMessage>;
}

impl FieldConstraintsDynExt for FieldDescriptor {
    fn field_constraints_dynamic(&self) -> Option<DynamicMessage> {
        dynamic_extension_constraints(&self.options(), "buf.validate.field", &BUF_VALIDATE_FIELD)
    }
}

/// Extension trait for extracting the `DynamicMessage` form of message constraints.
pub trait MessageConstraintsDynExt {
    /// Returns the raw `DynamicMessage` for the `buf.validate.message` extension.
    fn message_constraints_dynamic(&self) -> Option<DynamicMessage>;
}

impl MessageConstraintsDynExt for MessageDescriptor {
    fn message_constraints_dynamic(&self) -> Option<DynamicMessage> {
        dynamic_extension_constraints(
            &self.options(),
            "buf.validate.message",
            &BUF_VALIDATE_MESSAGE,
        )
    }
}

/// Extension trait for extracting the `DynamicMessage` form of oneof constraints.
pub trait OneofConstraintsDynExt {
    /// Returns the raw `DynamicMessage` for the `buf.validate.oneof` extension.
    fn oneof_constraints_dynamic(&self) -> Option<DynamicMessage>;
}

impl OneofConstraintsDynExt for OneofDescriptor {
    fn oneof_constraints_dynamic(&self) -> Option<DynamicMessage> {
        dynamic_extension_constraints(&self.options(), "buf.validate.oneof", &BUF_VALIDATE_ONEOF)
    }
}

/// Whether `rules` — the dynamic form of a `buf.validate` rules message, from
/// any descriptor pool — carries data this crate's schema does not define: an
/// unknown field, a field the vendored `validate.proto` lacks, or an enum
/// number without a value in its enum. Typed decoding drops such data or
/// keeps it as a bare number, so the rule would not be enforced.
#[must_use]
pub fn has_undefined_rule_data(rules: &DynamicMessage) -> bool {
    if rules.unknown_fields().next().is_some() {
        return true;
    }
    let schema = DESCRIPTOR_POOL.get_message_by_name(rules.descriptor().full_name());
    rules.fields().any(|(field, value)| {
        schema
            .as_ref()
            .is_some_and(|schema| schema.get_field(field.number()).is_none())
            || value_has_undefined_data(value, &field.kind())
    }) || rules
        .extensions()
        .any(|(extension, value)| value_has_undefined_data(value, &extension.kind()))
}

fn value_has_undefined_data(value: &Value, kind: &Kind) -> bool {
    match value {
        Value::Message(message) => has_undefined_rule_data(message),
        Value::EnumNumber(number) => kind.as_enum().is_some_and(|declared| {
            DESCRIPTOR_POOL
                .get_enum_by_name(declared.full_name())
                .unwrap_or_else(|| declared.clone())
                .get_value(*number)
                .is_none()
        }),
        Value::List(values) => values
            .iter()
            .any(|value| value_has_undefined_data(value, kind)),
        Value::Map(entries) => kind.as_message().is_some_and(|entry| {
            let value_kind = entry.map_entry_value_field().kind();
            entries
                .values()
                .any(|value| value_has_undefined_data(value, &value_kind))
        }),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use pretty_assertions::assert_eq;

    use super::*;

    fn descriptor_field(message: &str, field: &str) -> FieldDescriptor {
        DESCRIPTOR_POOL
            .get_message_by_name(message)
            .and_then(|message| message.get_field_by_name(field))
            .expect("descriptor field must exist")
    }

    #[test]
    fn typed_helpers_return_none_when_extension_is_absent() {
        let field = descriptor_field("buf.validate.FieldRules", "required");
        let message = DESCRIPTOR_POOL
            .get_message_by_name("buf.validate.FieldRules")
            .expect("message must exist");
        let oneof = message
            .oneofs()
            .find(|oneof| oneof.name() == "type")
            .expect("oneof must exist");

        assert_eq!(field_constraints_typed(&field).ok().flatten(), None);
        assert_eq!(message_constraints_typed(&message).ok().flatten(), None);
        assert_eq!(oneof_constraints_typed(&oneof).ok().flatten(), None);
    }

    #[test]
    fn typed_predefined_helper_decodes_known_extension() {
        let field = descriptor_field("buf.validate.RepeatedRules", "min_items");
        let rules = predefined_constraints_typed(&field)
            .expect("predefined extension should decode")
            .expect("predefined extension should be present");
        assert_eq!(rules.cel.len(), 1);
    }

    fn rules_descriptor(name: &str) -> MessageDescriptor {
        DESCRIPTOR_POOL
            .get_message_by_name(name)
            .unwrap_or_else(|| panic!("`{name}` is in the descriptor pool"))
    }

    fn number(message: &str, field: &str) -> u32 {
        rules_descriptor(message)
            .get_field_by_name(field)
            .unwrap_or_else(|| panic!("`{message}` has `{field}`"))
            .number()
    }

    fn varint_field(number: u32, value: u64) -> Vec<u8> {
        let mut out = Vec::new();
        prost::encoding::encode_key(number, prost::encoding::WireType::Varint, &mut out);
        prost::encoding::encode_varint(value, &mut out);
        out
    }

    fn message_field(number: u32, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        prost::encoding::encode_key(number, prost::encoding::WireType::LengthDelimited, &mut out);
        prost::encoding::encode_varint(body.len() as u64, &mut out);
        out.extend_from_slice(body);
        out
    }

    fn undefined(message: &str, encoded: &[u8]) -> bool {
        let rules = DynamicMessage::decode(rules_descriptor(message), encoded)
            .expect("rules message decodes");
        has_undefined_rule_data(&rules)
    }

    const FIELD: &str = "buf.validate.FieldRules";
    const STRING: &str = "buf.validate.StringRules";
    /// A field number no rules message defines (below the extension range).
    const UNDEFINED: u32 = 999;

    #[test]
    fn defined_rule_data_is_accepted() {
        let string = message_field(
            number(FIELD, "string"),
            &varint_field(number(STRING, "min_len"), 1),
        );
        assert!(!undefined(FIELD, &string));
        assert!(!undefined(FIELD, &varint_field(number(FIELD, "ignore"), 1)));
        assert!(!undefined(
            "buf.validate.OneofRules",
            &varint_field(number("buf.validate.OneofRules", "required"), 1)
        ));
    }

    #[test]
    fn unknown_fields_are_undefined_at_any_depth() {
        assert!(undefined(FIELD, &varint_field(UNDEFINED, 1)));
        assert!(undefined(
            FIELD,
            &message_field(number(FIELD, "string"), &varint_field(UNDEFINED, 1))
        ));
        assert!(undefined(
            "buf.validate.MessageRules",
            &varint_field(UNDEFINED, 1)
        ));
        assert!(undefined(
            "buf.validate.OneofRules",
            &varint_field(UNDEFINED, 1)
        ));
    }

    #[test]
    fn enum_numbers_without_a_value_are_undefined() {
        assert!(undefined(FIELD, &varint_field(number(FIELD, "ignore"), 99)));
        let regex = varint_field(number(STRING, "well_known_regex"), 99);
        assert!(undefined(
            FIELD,
            &message_field(number(FIELD, "string"), &regex)
        ));

        // repeated.items.ignore
        let items = message_field(
            number("buf.validate.RepeatedRules", "items"),
            &varint_field(number(FIELD, "ignore"), 99),
        );
        assert!(undefined(
            FIELD,
            &message_field(number(FIELD, "repeated"), &items)
        ));
    }

    /// Rules read through a pool whose `validate.proto` is newer than the
    /// vendored one: the field is known there and undefined here.
    #[test]
    fn fields_of_a_newer_schema_are_undefined() {
        use prost_reflect::prost_types::field_descriptor_proto::{Label, Type};
        use prost_reflect::prost_types::{FieldDescriptorProto, FileDescriptorSet};
        use prost_reflect::{DescriptorPool, Value};

        let mut files: Vec<_> = DESCRIPTOR_POOL.file_descriptor_protos().cloned().collect();
        let string_rules = files
            .iter_mut()
            .find(|file| file.name() == "buf/validate/validate.proto")
            .and_then(|file| {
                file.message_type
                    .iter_mut()
                    .find(|message| message.name() == "StringRules")
            })
            .expect("validate.proto defines StringRules");
        string_rules.field.push(FieldDescriptorProto {
            name: Some("newer_rule".to_string()),
            number: Some(i32::try_from(UNDEFINED).expect("fits")),
            label: Some(Label::Optional as i32),
            r#type: Some(Type::Bool as i32),
            ..Default::default()
        });
        let newer = DescriptorPool::from_file_descriptor_set(FileDescriptorSet { file: files })
            .expect("modified schema builds");

        let message = |name: &str| {
            DynamicMessage::new(newer.get_message_by_name(name).expect("message exists"))
        };
        let mut string = message(STRING);
        string.set_field_by_name("min_len", Value::U64(1));
        let mut rules = message(FIELD);
        rules.set_field_by_name("string", Value::Message(string.clone()));
        assert!(!has_undefined_rule_data(&rules));

        string.set_field_by_name("newer_rule", Value::Bool(true));
        rules.set_field_by_name("string", Value::Message(string));
        assert!(has_undefined_rule_data(&rules));
    }
}
