# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.7.0] - 2026-12-09

### Added

- CEL rules are checked when compiled, predefined rules included. Selecting a field the message does not define (`this.b`) and calling a member function on a scalar that no overload accepts (`this.count.startsWith('x')` on an `int32`) are a `CompilationError`. Only operands of a known type are checked: `dyn()`, lists, maps, well-known types and comprehension variables are not.
- CEL strings extension, as in protovalidate-go: `charAt`, `indexOf`, `lastIndexOf`, `join`, `lowerAscii`, `upperAscii`, `replace`, `split`, `substring`, `trim`, `reverse`, `strings.quote`.
- `ValidatorOption::CelIterationLimit(Option<NonZeroU64>)`: the comprehension iterations one CEL rule evaluation may perform. `None` removes the limit.
- `Error::LimitExceeded(LimitExceededError)`, returned when a rule exceeds that limit. The `tonic` feature maps it to `Code::InvalidArgument`.
- `make conformance-count`: runs the suite and fails unless the harness report and both READMEs state `CONFORMANCE_PASSED` of `CONFORMANCE_TOTAL` cases. CI runs it instead of `make conformance`.
- Tests against the vendored schema: `upstream_messages` requires every rule id to be violated by a sweep vector with a message that fits the schema's template, and `rule_coverage` requires every rule field to be set in `parity.proto`.
- Tests for the v1.3.0 corpus additions on the prost- and buffa-generated validators.
- `rules_meta` functions that render their arguments: `numeric::render` / `in_message` / `not_in_message`, `bytes::in_message` / `not_in_message`, `timestamp::fmt` / `const_message` / `within_message`, `field_mask::const_message` / `in_message` / `not_in_message`, `string::well_known_message` / `well_known_empty_message` / `well_known_has_empty_rule`, and the constants `string::HEADER_*_MESSAGE`, `bytes::UUID_EMPTY_MESSAGE`, `oneof::REQUIRED_MESSAGE`.
- `prost-protovalidate-types`: `has_undefined_rule_data` and `OneofConstraintsDynExt`.

### Changed

- BREAKING: violation message text follows protovalidate v1.3.0 (`value must be greater than 5` is now `must be greater than 5`). Rule ids and field paths are unchanged. Code that compares message text must be updated:
  - `in` / `not_in` list their values in schema order (`must be in list [2, 3]`);
  - `bytes` values are lowercase hex (`must be 0099`);
  - `timestamp` bounds are RFC 3339, and `within` shows its duration;
  - infinite `float` / `double` values read `Infinity` / `-Infinity`;
  - `repeated`, `map` and `field_mask` rules use the upstream wording;
  - well-known string formats, HTTP header rules and `bytes.uuid` on an empty value carry a message;
  - a required oneof reports `exactly one field is required in oneof`;
  - a CEL rule without `message` reports `"<expression>" returned false`.

  A `float` rule value keeps its shortest form (`0.1`). CEL-based implementations widen it to `double` and print `0.10000000149011612`.
- BREAKING: CEL rules run on `cel` 0.16.1 (was 0.13.0), which follows the CEL specification:
  - `size()` of a string counts code points, not bytes;
  - `contains` exists for strings and bytes only; use `x in list` for lists and maps;
  - `-x` for the minimum `int64`, `int(NaN)`, a duration literal out of range and `string()` of bytes that are not UTF-8 are runtime errors;
  - `format` supports `%e`, `%x`, `%X`, `%b`, `%o` and a precision (`%.2f`), `%d` no longer truncates a double, and an unknown clause is a runtime error.
- BREAKING: the protovalidate CEL functions are member functions only, as upstream declares them: `this.isNan()`, not `isNan(this)`. This applies to `isNan`, `isInf`, `isHostname`, `isEmail`, `isIp`, `isIpPrefix`, `isUri`, `isUriRef` and `isHostAndPort`.
- BREAKING: one CEL rule evaluation is limited to 1 000 000 comprehension iterations, nested ones included. Beyond that, validation fails with `Error::LimitExceeded`. The limit counts iterations, not time: a function called in a comprehension is one iteration whatever it scans (`this.all(x, x in this)` over 40 000 elements took 5.6 s, 2026-12-09).
- BREAKING: a CEL rule with a type error listed under Added is a `CompilationError`. Before, `this.nope == 1` was a `RuntimeError`, while `has(this.nope)` and an operand skipped by `&&` / `||` raised no error.
- BREAKING: rule data the vendored schema does not define is a `CompilationError`: unknown fields in `(buf.validate.message)` and `(buf.validate.oneof)` options, a field of a newer `validate.proto`, an enum number without a value. Before, only unknown fields in `(buf.validate.field)` were reported. `ValidatorOption::AllowUnknownFields` accepts all of it.
- BREAKING: each `float` / `double` rule is evaluated on its own, as in the schema. NaN violates every range rule with that rule's message, and `finite` no longer suppresses the other rules.
- BREAKING: combined range bounds are ordered as the schema orders them. Equal bounds select the inclusive rule for every pair of sides: `{ gt: 5, lt: 5 }` is `gt_lt` and rejects every value (it was `gt_lt_exclusive`, which rejected only 5). A NaN bound beside another bound applies no range rule; `rules_meta::numeric::range_rule` returns `None` for it.
- BREAKING: `Violation::new_constraint` is removed. Use `Violation::new` and `Violation::set_rule_path`. Code generated by `prost-protovalidate-build` 0.6 must be regenerated.
- BREAKING (`prost-protovalidate-types`): `rules_meta` items that cannot render their arguments are removed: `numeric::IN_MESSAGE` / `NOT_IN_MESSAGE` / `nan_range_rule`, `bytes::IN_MESSAGE` / `NOT_IN_MESSAGE`, `timestamp::CONST_MESSAGE` / `WITHIN_MESSAGE` / `range_message`, `field_mask::CONST_MESSAGE` / `IN_MESSAGE` / `NOT_IN_MESSAGE`. Use the functions listed under Added.
- Conformance: 2886/2886 cases of the v1.3.0 corpus pass with `--strict_message --strict_error` and no expected failures. The previous gate compared rule ids and paths only.
- `validate.proto` is synced to protovalidate v1.3.0 (from v1.2.2). Upstream added no rules, fields or rule ids. The harness requires Go 1.26.
- `harness.proto` is an upstream copy. `make sync-schema` vendors it with `validate.proto`, and `make sync-schema-check` fails on drift in either file.
- Conformance binaries are installed into `target/bin`, and the harness runs with `--timeout 60s`.
- Dependencies: `cel` 0.16.1 with its `regex` and `chrono` features only; `syn` 3 and `prettyplease` 0.3 in `prost-protovalidate-build`; `buffa` 0.9.2 in the test crates; `serde_json` 1.0.157 (RUSTSEC-2026-0649, -0650, -0659). MSRV stays 1.86.
- `cargo deny` ignores RUSTSEC-2026-0543 (`chrono`) and RUSTSEC-2026-0555 (`chrono-tz`). Both are "unmaintained" notices, and the `cel` crate's time values are chrono types.
- The publish workflow requires a dated changelog heading for the tag.
- Manifests: `homepage` and the workspace-level `documentation` are removed. Cargo reports both as redundant.

### Fixed

- Message-level `cel` rules reported an empty message.
- CEL rules could not name an enum value: `this.format != pkg.v1.Format.ZALANDO` failed with `Undeclared reference to 'pkg'`. A qualified enum value name (`pkg.Enum.VALUE`, nested enums included) is now its number in message, field and predefined rules, as in protovalidate-go. A name with a leading dot (`.pkg.Enum.VALUE`) is not resolved. Reported by [theoretick](https://github.com/theoretick) in [#15](https://github.com/zs-dima/prost-protovalidate/issues/15).
- Generated validators accepted `string.host_and_port` values without a port.
- Both engines rejected an empty string under `string.uri_ref`. The schema defines no such rule.
- The generator skipped rules it does not know. Such a message now goes to the runtime validator, which reports them (a build error under `fail_on_runtime_only(true)`).
- The generator panicked on an infinite or NaN `float` / `double` rule value (`double.lt = inf`).
- An empty value under `bytes.ip`, `bytes.ipv4` or `bytes.ipv6` reported the rule path `bytes.ip_empty`. It is `bytes.ip`, as for `bytes.uuid`.
- A negative `google.protobuf.Duration` reached CEL rules with a wrong value: -1.5 s arrived as -0.5 s.
- Message text in three edge cases now matches the Go implementation: a control character in the expression of `"<expression>" returned false` (`\x01`), a duration whose nanoseconds a `double` cannot hold, and invalid UTF-8 in a `bytes` list.
- CEL `contains` on bytes panicked on an empty argument.
- `prost-protovalidate-build` was published without the license files.
- `make conformance-harness` under a POSIX shell on Windows installed the harness into the default `GOBIN`.

## [0.6.1] - 2026-11-07

### Fixed

- **CEL `has()` through index operands.** `has(this.items[0].x)` and `has(this.m['k'].x)` always returned `true`: the presence-path walker stopped at the `_[_]` call, so the field was never registered and reflection filled in its default. The walker now steps over `_[_]` / `_[?_]` and registers the field under its parent collection's path, matching how list elements and map values are reflected. All elements of a collection share one presence path, so an unguarded read of that field on another element errors with "no such key" when it is unset — the same trade-off non-indexed paths already make. Contributed by [DevTamer](https://github.com/DevTamer) in [#13](https://github.com/zs-dima/prost-protovalidate/pull/13).
- **Clippy 1.99 (`assert_is_empty`).** Tests asserted `x.is_empty()`, which the new lint rejects under `-D warnings`, so CI on `main` went red. Replaced with `assert_eq!` forms that print the value on failure.
- **Line endings.** Added `.gitattributes` with `* text=auto eol=lf` so Windows checkouts keep LF instead of converting to CRLF.

## [0.6.0] - 2026-07-10

### Added

- **`prost-protovalidate-build` — `Builder::runtime_bridge`.** Opt-in mode
  (buffa backend only) that gives messages the compile-time generator cannot
  cover — CEL rules, predefined CEL, or shapes otherwise routed to the runtime —
  a generated `impl Validate` that encodes the message to protobuf wire bytes and
  validates it through the runtime `Validator`, reusing the full engine
  (including the CEL interpreter) instead of a `cargo:warning` skip or a hard
  error. One library now emits compile-time validators for the **entire**
  `buf.validate` rule surface against buffa-generated types: standard rules
  inline, everything else through the bridge — so the buffa path reaches the same
  coverage as the runtime `Validator`. Mutually exclusive with
  `fail_on_runtime_only` (returns the new `Error::ConflictingOptions`); the routed
  messages pull `prost-protovalidate`'s `reflect`/`cel` features into the
  consumer, while standard-only builds keep the slim `fail_on_runtime_only`
  footprint.
- **`prost_protovalidate::bridge`** (feature `reflect`) — `RuntimeBridge`
  (`from_fds` / `validate_wire`) plus `error_to_validation_error`, the runtime
  surface the `runtime_bridge` generated code targets. Self-contained so the
  generated code references only `::prost_protovalidate::*` (no direct
  `prost-reflect` dependency in the consumer).
- **`string.protobuf_fqn` / `string.protobuf_dot_fqn`** well-known string rules
  (re-added upstream in protovalidate v1.2.0) — validate that a string is a valid
  Protobuf fully-qualified name, without or with a leading dot. Available on both
  the runtime `Validator` and the compile-time backend, and exposed as
  `validators::is_protobuf_fqn` / `is_protobuf_dot_fqn`.

### Changed

- **BREAKING (`prost-protovalidate-types`): Synced `validate.proto` to upstream
  protovalidate v1.2.2** (from v1.1.1), re-adding the `string.protobuf_fqn` /
  `string.protobuf_dot_fqn` rules removed in 0.3.0. The generated
  `string_rules::WellKnown` enum gains `ProtobufFqn` and `ProtobufDotFqn`
  variants — breaking for exhaustive matches on that enum (also reachable
  through `prost_protovalidate::types`), hence the 0.6.0 bump. The conformance
  harness pin moved to v1.2.2; full conformance retained — **2872/2872** tests
  pass (0 expected failures).

## [0.5.0] - 2026-07-07

### Added

- **`prost-protovalidate-build` — buffa codegen backend.** New `Backend` enum
  (`Prost` default, `Buffa`) selected via `Builder::backend`. In `Buffa` mode the
  generated `impl Validate` blocks target
  [`buffa`](https://crates.io/crates/buffa)-generated message types (`buffa-build`,
  or a wrapper such as `connectrpc-build`): message-field presence goes through
  `MessageField` (`is_set` / `is_unset` / `as_option`) instead of `Option`, enum
  accesses are normalized with `EnumValue::to_i32` (singular, repeated, and map
  elements), type idents stay verbatim (proto `UUID` stays Rust `UUID` — prost
  renames it to `Uuid`), and field/module names follow buffa-codegen's snake-casing
  and keyword escaping. Type paths are resolved from a descriptor-pool-derived map
  with sub-package / nested-module deconfliction rather than guessed from name
  shape. Pairing the buffa backend with `default-features = false` on
  `prost-protovalidate` gives build-time validation with no `prost-reflect` and no
  CEL anywhere in the runtime dependency graph.
- **`prost-protovalidate-build` — `Builder::fail_on_runtime_only`.** Opt-in flag
  that turns "route to the runtime `Validator`" outcomes (messages with CEL rules,
  or shapes the generator cannot cover) into a hard build error (new
  `Error::RuntimeOnly` variant) instead of a `cargo:warning` skip. For consumers
  that ship no runtime validation path, so a rule can never be silently dropped.
- **Optional `reflect` feature on `prost-protovalidate`** (default on, implied by
  `cel`). Gates runtime reflection: the descriptor-driven `Validator`, validation
  filters (`Filter`, `ValidationOption`, `ValidatorOption`), edition normalization
  (`normalize_edition_descriptor_set`), and `Violation` rule-path hydration.
  Disabling it yields a slim, `prost-reflect`-free build carrying only the
  `Validate` trait, `Violation` / `ValidationError`, the `validators` format
  helpers, and `time` — the exact surface `prost-protovalidate-build` generated
  code depends on. With the feature off, `Violation::to_proto` emits rule-path
  elements with names only (no `field_number` / `field_type`); the string accessors
  (`field_path`, `rule_path`, `rule_id`, `message`) are unaffected.
- **Optional `reflect` feature on `prost-protovalidate-types`** (default on). Gates
  the `DESCRIPTOR_POOL` static, the `buf.validate` extension-descriptor statics, and
  the constraint-extraction traits and typed helpers (`FieldConstraintsExt`,
  `MessageConstraintsExt`, …), now housed in a new `constraints` module. Disabling
  it leaves a reflection-free build of just the generated prost types and
  `rules_meta`.

### Changed

- **`default-features = false` now selects the slim build.** In 0.4.x, disabling
  default features produced a CEL-free build that still included the runtime
  `Validator` (`prost-reflect` was a hard dependency). In 0.5.0 the `Validator`,
  validation filters, and edition normalization are gated behind the new `reflect`
  feature, and `cel` implies `reflect`. Consumers that disabled `cel` for a lighter
  build but still use `Validator` / `validate` must switch to
  `default-features = false, features = ["reflect"]`. Default builds (with `cel`)
  are unaffected. The resulting three-tier footprint is `cel` ⊃ `reflect` ⊃ slim.
- Format validators moved from the reflection-gated `validator/formats` module to a
  top-level `formats` module so the public `validators::*` helpers compile without
  `reflect`. No change to the `validators` public API.
- `prost-protovalidate` now declares its `prost-protovalidate-types` dependency
  explicitly (not through `workspace = true`) so `default-features` can be toggled
  and re-enabled through the `reflect` feature; Cargo forbids overriding
  `default-features` through workspace inheritance.
- Internal parity infrastructure: new `prost-protovalidate-tests-buffa` crate
  (`publish = false`) generates `impl Validate` against buffa types for the shared
  `parity.proto` corpus and asserts identical `Violation` output against the runtime
  `Validator`; the descriptor-driven boundary-vector generator was extracted to
  `prost-protovalidate-tests::sweep` and now drives both the prost and buffa parity
  sweeps. `make lint` / `make test-no-cel` gained `--features reflect` jobs; the
  benchmark suite now requires the `cel` feature.

## [0.4.3] - 2026-07-06

### Added

- **`prost_protovalidate_types::rules_meta`** — new public module centralizing
  the canonical `buf.validate` rule ids, violation-message templates, and
  range-combination tables. Single source of truth consumed by both the runtime
  `Validator` and the `prost-protovalidate-build` code generator, so the two
  engines can no longer drift on rule ids or messages.

### Changed

- Runtime validator internals now source rule ids/messages from `rules_meta`
  instead of hardcoding them across `validator/rules/*`; format validators were
  extracted into `validator/formats` and descriptor/wire helpers into
  `validator/descriptor_set` + `validator/wire`. No public API or behavior
  change — full conformance retained (2854/2854).
- `prost-protovalidate-build` codegen now emits rule ids/messages from the same
  `rules_meta` tables the runtime uses, guaranteeing parity by construction.
- `prost-protovalidate-build` dependency footprint trimmed: `prost-build` and
  `prost-reflect-build` moved from `[dependencies]` to `[dev-dependencies]`
  (used only by the crate's own tests). Downstream `build.rs` consumers no
  longer pull them transitively.

## [0.4.2] - 2026-05-22

### Fixed

- **docs.rs build.** Removed a stray `#[cfg_attr(docsrs, doc(cfg(feature = "cel")))]` on a `pub(crate)` module in `validator/evaluator/mod.rs`. The attribute required the unstable `feature(doc_cfg)` (gated under the `docsrs` cfg that docs.rs sets via `rustdoc-args = ["--cfg", "docsrs"]`) and rendered no visible docs anyway — rustdoc only emits feature-gate badges for `pub` items. The 0.4.1 release builds locally but fails on docs.rs.

## [0.4.1] - 2026-05-22

### Added

- **`prost-protovalidate-build` — compile-time validators for messages with standard-only rules.** New build-time code generator that emits `impl prost_protovalidate::Validate` for messages whose `buf.validate` rules are all standard, evaluated through monomorphized direct field access at runtime — no `prost-reflect` transcoding, no CEL interpreter on the hot path. Combined with `default-features = false` on `prost-protovalidate`, the entire `cel` / `chrono` / `paste` / `thiserror` 1.x subtree drops out of consumer builds. Messages with any CEL rule, predefined CEL rule, time-relative timestamp rule (`lt_now` / `gt_now` / `within`), invalid regex, `repeated.unique` on non-hashable elements, real-oneof field with direct field rules, WKT-wrappers inside repeated/maps, or a nested runtime-only dependency are routed to the runtime `Validator` with a `cargo:warning=` diagnostic — never silently skipped. The capability analyzer also rejects rule-type / field-kind mismatches (e.g. `string` rules on an `int32` field) with the runtime's wording, so codegen never emits Rust that fails to compile.
- **Optional `cel` feature flag on `prost-protovalidate`** (default on) — opt out of the CEL interpreter for a lighter dependency tree. Disabling it removes `cel`, `chrono`, `paste`, and `thiserror` 1.x from the transitive dependency tree. With the feature off, any message annotated with CEL rules or predefined CEL rules produces an actionable `CompilationError` mentioning the feature flag — never silently skipped.
- **`prost_protovalidate::Validate` trait** — the public contract implemented by generated validators. Signature: `fn validate(&self) -> Result<(), ValidationError>`. Documented that enrichment accessors (`field_descriptor()`, `field_value()`, `rule_descriptor()`, `rule_value()`) return `None` for violations produced by generated code.
- **`prost_protovalidate::validators` module** — public re-exports of the format validators (`is_email`, `is_hostname`, `is_ip`, `is_ipv4`, `is_ipv6`, `is_uri`, `is_uri_ref`, `is_uuid`, `is_tuuid`, `is_ulid`, `is_ip_prefix`, `is_ipv4_prefix`, `is_ipv6_prefix`, `is_host_and_port`, `is_http_header_name`, `is_http_header_value`) so generated validators can call them without reimplementation.
- **`validators::fieldmask_covers`** — allocation-free public helper exposing the `FieldMask` path-coverage check shared by the runtime evaluator and the generated `field_mask.in` / `field_mask.not_in` validators. The generated code formerly inlined `_p.starts_with(&format!("{_a}."))` and allocated one `String` per path comparison; the helper compares via `as_bytes()[candidate.len()] == b'.'` and allocates nothing.
- **Optional `tonic` feature on `prost-protovalidate`** (default off) — gRPC integration. Adds `impl From<ValidationError> for tonic::Status` mapping to `Code::InvalidArgument`, plus a `ValidateRequest` extension trait so unary and server-streaming handlers can write `req.validate_inner()?`. `CompilationError` / `RuntimeError` / `Error::Compilation` / `Error::Runtime` map to `Code::Internal` with a fixed generic message; the underlying `cause` strings are not forwarded to the client. Callers needing the original cause must log it before invoking the `Into` conversion.
- **Optional `tonic-types` feature on `prost-protovalidate`** (default off, implies `tonic`) — attaches a `google.rpc.BadRequest` detail to validation-failure statuses, with one `FieldViolation` per `Violation`. Lets gRPC clients parse field-level errors programmatically without scraping the message string.
- **`prost_protovalidate::time::now_systemtime`** — public helper returning `prost_types::Timestamp` from `SystemTime::now()`. Same source the runtime `Validator` uses by default, exposed so generated `Validate` impls can read wall-clock time without a context parameter on the trait. See the time-relative timestamp codegen entry below.
- **`prost-protovalidate-build` — compile-time validators for time-relative timestamp rules.** `timestamp.lt_now`, `timestamp.gt_now`, and `timestamp.within` now generate inline checks that call `::prost_protovalidate::time::now_systemtime()` once per validation. Reads the same `SystemTime::now()` source the runtime's default `now_fn` uses. Tests that need a deterministic clock must use the runtime `Validator` with a `now_fn` override — the `Validate::validate(&self)` trait signature cannot accept an injected `now`.
- **`prost-protovalidate-build` — compile-time `repeated.unique` for `float` / `double`.** Generated code now hashes the canonical IEEE-754 bit pattern of each element (via `to_bits()`), normalising `+0.0` and `-0.0` to the same bit pattern and skipping `NaN` so multiple `NaN` values are allowed (mirrors `NaN != NaN`). Removes the runtime fallback for these element kinds. The runtime evaluator's existing `canonical_f32_bits` / `canonical_f64_bits` logic is the reference implementation; parity tests assert identical violation sets across both paths.

### Changed

- **CEL evaluator — skip the `now` binding when the program does not reference it.** The CEL evaluator now walks each compiled program's AST once at compile time, sets a `references_now` flag on the cached `CelRuleProgram`, and at evaluation skips both `(cfg.now_fn)()` (a `SystemTime::now()` syscall in the default config) and the `add_variable("now", …)` call when the flag is `false`. Saves one syscall per CEL rule evaluation on any message whose CEL rules don't use `now`.
- **`Violation::new` / `Violation::new_constraint`** are now `pub` (were `pub(crate)`). Their enrichment fields (`field_descriptor`, `field_value`, `rule_descriptor`, `rule_value`) remain `None` when constructed by generated code, which is documented on the `Validate` trait.
- **`Violation` helper methods** are now `pub`: `prepend_field_path`, `prepend_index`, `prepend_string_key`, `prepend_int_key`, `prepend_uint_key`, `prepend_bool_key`, `prepend_rule_path`, `without_rule_path`, `mark_for_key`, `for_key`. Generated code uses these to compose the same `field_path` / `rule_path` shapes the runtime evaluator produces.
- **`pub use regex;`** re-export on `prost-protovalidate` so generated code can reference `::prost_protovalidate::regex::Regex` for `string.pattern` / `bytes.pattern` rules without consumers adding a direct `regex` dependency.
- **Criterion benchmark suite** (`crates/prost-protovalidate/benches/validate.rs`): 38 benchmarks across `transcode_to_dynamic`, `format_validators` (every public validator on valid and invalid input), `validate_end_to_end` (cached and cold), and `validate_convenience` groups. Baseline numbers in `BENCHMARKS.md`. New `make bench` target. `[profile.bench]` with debug info enabled for profiler-friendly samples.
- **Parity test crate** (`crates/prost-protovalidate-tests`, internal, `publish = false`): exercises both the runtime `Validator` and generated `Validate` against the same proto fixtures, asserting identical `Violation` output for standard rules. Covers numerics (NaN / Inf / finite + range), strings (incl. well-known formats), bytes, enums, repeated, maps (key + value, ignore modes), durations, timestamps, field masks, oneofs (real + virtual, including the implicit `IGNORE_IF_ZERO_VALUE` upgrade for virtual-oneof members), and presence/`required` semantics across proto3 implicit and `optional` storage shapes.
- **CI**: new `--no-default-features` test and clippy jobs for `prost-protovalidate`; `cargo-semver-checks` job covering all three publishable crates.

### Changed

- **BREAKING (workspace)**: bumped to `v0.4.0`.
- Bumped `cel` 0.12 → 0.13. CEL evaluation now uses error-resilient `&&` / `||` operators (matches CEL spec semantics), overflow-safe integer math, and stricter map / string indexing (no implicit type coercion; `NoSuchOverload` returned when indexing into strings). Full conformance retained: 2854/2854 tests pass.
- Bumped `criterion` 0.5 → 0.8.2 (dev-dependency only). The benchmark file migrated from the deprecated `criterion::black_box` to `std::hint::black_box`, and every benchmark group now carries a `Throughput::Bytes` (format validators report MiB/s of input bytes; transcode reports MiB/s of `prost::Message::encoded_len`) or `Throughput::Elements` (end-to-end and convenience report Melem/s) annotation. `bench_validate_convenience` is now `validate_convenience/bool_rules` (grouped) for consistency. The bench suite was expanded from 14 to 38 benchmarks — every public format validator (16 total) is now benched on both valid and invalid inputs, surfacing early-exit performance characteristics.
- Removed obsolete `RUSTSEC-2024-0436` advisory ignore from `deny.toml`; `paste` is no longer a transitive dependency after the cel 0.13 upgrade (replaced upstream with `pastey`).

### Fixed

- CEL `has()` now correctly returns `false` for absent presence-tracked fields (proto2/proto3 messages, proto3 `optional`, oneof members) when reflecting messages for user-written `cel:` rules. Previously every field key was inserted into the reflected map, so `has(this.field)` always returned `true` and guarded selectors like `!has(this.x) || this.x.min_len == 1` did not short-circuit. Repeated and map fields remain visible to preserve existing collection-default behaviour. Regression introduced in 0.2.0 (`2853074`).
- **Codegen parity bugs** caught before any release of `prost-protovalidate-build`:
  - Float / double `finite` rule is now generated; range checks short-circuit on `NaN` with the runtime's exact `<prefix>.<bound>` rule id and rule path. Previously NaN passed every `gt` / `gte` / `lt` / `lte` comparison silently (IEEE-754 returns false for any NaN comparison) and `finite` was silently dropped.
  - Fields listed in a `MessageRules.oneof` virtual oneof now receive the implicit `IGNORE_IF_ZERO_VALUE` upgrade when no explicit ignore is set, matching runtime's `is_part_of_message_oneof` short-circuit. Previously a zero-valued virtual-oneof member could emit violations the runtime suppresses.
  - `repeated.items.ignore`, `map.keys.ignore`, and `map.values.ignore` are now honored at the per-element level (`IGNORE_ALWAYS` skips nested checks; `IGNORE_IF_ZERO_VALUE` wraps them in a default-value guard).
  - `required = true` on a proto3 implicit scalar no longer emits `self.x.is_none()` against a bare `T`; presence detection now uses `FieldDescriptor::supports_presence()` so only fields whose prost storage is actually `Option<T>` get the `is_some()` check.

### Known limitations

- **`bytes.pattern` on invalid UTF-8 (compile-time path)**: when a `bytes` field carries a `pattern` rule and the value is not valid UTF-8, the generated `Validate` impl produces a `bytes.pattern` violation. The runtime `Validator` returns a `RuntimeError` for the same input instead — the `Validate` trait's `Result<(), ValidationError>` signature cannot carry a runtime error. This is the only intentional behavioural divergence between the compile-time and runtime paths; valid-UTF-8 input is unaffected. Route bytes-pattern fields that need the runtime error surface through `Validator::validate` rather than the compile-time path.

## [0.3.0] - 2026-02-28

### Changed

- **BREAKING** (`prost-protovalidate-types`): Synced `validate.proto` to upstream `buf.build/bufbuild/protovalidate` v1.1.1 — `string.protobuf_fqn` / `string.protobuf_dot_fqn` rules removed upstream, removing `string_rules::WellKnown::ProtobufFqn` and `::ProtobufDotFqn` enum variants from the generated types.
- CEL error messages now use `"value must …"` prefix (upstream change in protovalidate v1.1.1).
- Removed internal `WellKnownStringRule::ProtobufFqn` and `WellKnownStringRule::ProtobufDotFqn` variants.

## [0.2.0] - 2026-02-28

### Added

- Edition 2023 `DELIMITED` (group) encoding support via `TYPE_MESSAGE` to `TYPE_GROUP` normalization in `editions.rs`.
- Full conformance: 2854/2854 protovalidate tests pass (0 expected failures).
- Typed helper functions for extension extraction with concrete error types (`field_constraints_typed`, `message_constraints_typed`, `oneof_constraints_typed`, `predefined_constraints_typed`).
- `ConstraintDecodeError` enum with granular error variants for descriptor pool initialization, missing extensions, and decode failures.
- `Violation` accessor methods: `field_path()`, `rule_path()`, `rule_id()`, `message()`, `field_descriptor()`, `field_value()`, `rule_descriptor()`, `rule_value()`.
- `Violation` setter methods: `set_field_path()`, `set_rule_path()`, `set_rule_id()`, `set_message()`.
- `ValidationError` accessor methods: `violations()`, `into_violations()`, `len()`, `is_empty()`.
- `ValidationError::new()` and `ValidationError::single()` are now public constructors.
- Property-based tests for path round-tripping and edition normalization idempotency.
- `validate_repeated_unique_rule_type` compilation check: `repeated.unique` is now rejected for message item types.

### Changed

- **BREAKING**: `Violation` struct fields are now private. Use the new accessor and setter methods instead.
- **BREAKING**: `ValidationError.violations` field is now private. Use `violations()`, `into_violations()`, `len()`, `is_empty()` instead.
- **BREAKING** (`prost-protovalidate-types`): Replaced `anyhow` errors with `thiserror`-based `ConstraintDecodeError`. Extension trait methods now return `ConstraintDecodeResult<T>` instead of `anyhow::Result<Option<T>>`.
- **BREAKING** (`prost-protovalidate-types`): `OneofConstraintsExt::is_required()` replaced by fallible `try_is_required()`.
- **BREAKING** (`prost-protovalidate-types`): `DESCRIPTOR_POOL` initialization is now fallible — panics on decode failure replaced with graceful error propagation via `descriptor_pool_decode_error()`.
- Upgraded `fluent-uri` from 0.3 to 0.4.
- Removed direct `serde` dependency (unused; `serde_json` retained).
- Removed direct `anyhow` dependency.
- Deduplicated `prepend_rule_prefix` into `evaluator::mod.rs`.
- Deduplicated `kind_to_descriptor_type` between `violation.rs` and `builder.rs`.
- Conformance executor: extracted `run()` from `main()`, replaced `expect()` with `Result` propagation.
- Conformance executor: `catch_unwind_silent` renamed to `catch_unwind_safe`, panic hook suppression removed.
- Import ordering normalized to `std → external → workspace → local` across all modules.

### Fixed

- `Violation::to_proto()` no longer double-applies field descriptor to the first path element, fixing corrupted nested field paths.

## [0.1.0] - 2026-02-21

### Added

- Runtime validation engine with CEL expression support (`prost-protovalidate`).
- Generated `buf.validate` proto types with `prost` and `prost-reflect` (`prost-protovalidate-types`).
- Dynamic field inspection via `prost-reflect` descriptors.
- Evaluator caching for repeated validations (`Validator`).
- Global convenience function (`validate`) for one-off checks.
- Extension traits for extracting constraints from descriptors (`FieldConstraintsExt`, `MessageConstraintsExt`, `OneofConstraintsExt`, `PredefinedConstraintsExt`).
- Support for standard scalar rules, enum, map, repeated, any, duration, timestamp, and field mask rules.
- Predefined rule evaluation via `buf.validate.predefined` extensions.
- Per-call validation options (`FailFast`, `Filter`, `NowFn`).
- Validator construction options (`DisableLazy`, `AdditionalDescriptorSetBytes`, `MessageDescriptors`).

[Unreleased]: https://github.com/zs-dima/prost-protovalidate/compare/v0.7.0...HEAD
[0.7.0]: https://github.com/zs-dima/prost-protovalidate/compare/v0.6.1...v0.7.0
[0.6.1]: https://github.com/zs-dima/prost-protovalidate/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/zs-dima/prost-protovalidate/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/zs-dima/prost-protovalidate/compare/v0.4.3...v0.5.0
[0.4.3]: https://github.com/zs-dima/prost-protovalidate/compare/v0.4.2...v0.4.3
[0.4.2]: https://github.com/zs-dima/prost-protovalidate/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/zs-dima/prost-protovalidate/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/zs-dima/prost-protovalidate/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/zs-dima/prost-protovalidate/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/zs-dima/prost-protovalidate/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/zs-dima/prost-protovalidate/releases/tag/v0.1.0
