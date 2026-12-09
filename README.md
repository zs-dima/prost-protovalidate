# prost-protovalidate

[![Crates.io](https://img.shields.io/crates/v/prost-protovalidate.svg)](https://crates.io/crates/prost-protovalidate)
[![docs.rs](https://img.shields.io/docsrs/prost-protovalidate)](https://docs.rs/prost-protovalidate)
[![License](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg)](LICENSE-MIT)
[![MSRV](https://img.shields.io/badge/MSRV-1.86-blue.svg)](https://blog.rust-lang.org/2025/04/03/Rust-1.86.0.html)

**English** · [Español](README.es-ES.md)

Validation for Protocol Buffer messages using [buf.validate](https://github.com/bufbuild/protovalidate) rules — a runtime engine built on `prost-reflect`, plus a **compile-time validation path via [`prost-protovalidate-build`](crates/prost-protovalidate-build/)** targeting both [`prost`](https://crates.io/crates/prost) and [`buffa`](https://crates.io/crates/buffa) message types.

By default, `prost-protovalidate` evaluates `buf.validate` constraints (including Common Expression Language / CEL expressions) at runtime through `prost-reflect`, enforcing rules directly from your single source of truth — your `.proto` files. For messages with standard (non-CEL) rules, `prost-protovalidate-build` generates `impl Validate` at compile time so validation runs through monomorphized direct field access — the fastest path at runtime: no reflection, no CEL interpreter on the hot path. On the buffa backend, CEL-bearing messages can additionally be routed through the runtime engine (`runtime_bridge`), giving buffa types the **full** `buf.validate` rule surface from one library.

## Key Features

- **Compile-time validation (fastest path at runtime)** — [`prost-protovalidate-build`](crates/prost-protovalidate-build/) emits `impl Validate` for messages with standard-only rules; no `prost-reflect` transcoding, no CEL interpreter, monomorphized direct field access. Combined with `default-features = false` on `prost-protovalidate`, the entire `cel` / `chrono` / `pastey` / `thiserror` 1.x subtree drops out of your build. Trades binary size and build time for hot-path speed; messages with CEL automatically fall back to the runtime `Validator` (with a `cargo:warning=` diagnostic, never silently skipped).
- **Runtime validation with CEL** — Leverages `prost-reflect` to dynamically inspect message fields and evaluate complex validation rules, including arbitrary CEL expressions, at runtime.
- **CEL Evaluation** — Fully supports compiling and evaluating Common Expression Language (CEL) conditions for cross-field or complex constraints.
- **Proto as single source of truth** — Define validation rules inside `.proto` files using `buf.validate` and enforce them automatically in Rust.
- **One library for `prost` and `buffa`** — the same `buf.validate` rules, the same violation output, whichever protobuf runtime generates your types. Select `Builder::backend(Backend::Buffa)` for buffa (`buffa-build`, or a wrapper such as `connectrpc-build`).
- **Two engines, one rule source** — the runtime `Validator` and the compile-time generator both consume the canonical rule ids/messages in `prost-protovalidate-types::rules_meta`; a descriptor-driven parity sweep asserts identical violations across both engines, and a test requires the sweep to violate every rule id of the schema.
- **Harness-verified conformance** — the runtime engine passes all **2886/2886** cases of the upstream protovalidate conformance suite (v1.3.0) in the harness's strict mode, which also compares violation message text wherever the corpus states one.
- **Fail-closed or full-coverage routing** — `fail_on_runtime_only(true)` turns any rule the generator cannot cover into a hard build error (for services that ship no runtime validator); on buffa, `runtime_bridge(true)` instead delegates those messages to the embedded runtime engine for full CEL coverage.
- **Three footprint tiers** — full (`cel`, default) ⊃ `reflect` (runtime `Validator` without CEL) ⊃ slim (`default-features = false`; build-time validation only, no `prost-reflect` in the graph).
- **gRPC integration** — optional `tonic` feature maps `ValidationError` to `tonic::Status`, and `tonic-types` attaches `google.rpc.BadRequest` field-level details.
- **Edition 2023 support** — Normalizes Edition 2023 descriptors (including `DELIMITED` group encoding) so `prost-reflect` 0.16 handles them correctly.
- **Modular Crates** — Clear separation between raw protobuf types (`prost-protovalidate-types`) and the runtime validation engine (`prost-protovalidate`).

## Crates

| Crate                                                          | Purpose                                                         | Cargo section          |
| -------------------------------------------------------------- | --------------------------------------------------------------- | ---------------------- |
| [prost-protovalidate-types](crates/prost-protovalidate-types/) | `buf.validate` proto types with prost and prost-reflect support; hosts `rules_meta` (canonical rule ids/messages for both engines) | `[dependencies]`       |
| [prost-protovalidate](crates/prost-protovalidate/)             | Runtime validation engine (CEL parsing, constraint evaluation)  | `[dependencies]`       |
| [prost-protovalidate-build](crates/prost-protovalidate-build/) | Compile-time code generator for validation                      | `[build-dependencies]` |

## Quick Start

Add the dependencies to your `Cargo.toml`:

```toml
[dependencies]
prost = "0.14"
prost-protovalidate = "0.7"
```

### Feature Flags

| Feature       | Default         | Description                                                                                                                                                            |
| ------------- | --------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `cel`         | Yes             | CEL expression evaluation and `chrono` time support (implies `reflect`)                                                                                                |
| `reflect`     | Yes (via `cel`) | Runtime reflection: the descriptor-driven `Validator`, validation filters, `Violation` rule-path hydration, and the `bridge` module used by `runtime_bridge` generated code |
| `tonic`       | No              | gRPC integration: `From<ValidationError> for tonic::Status` and a `ValidateRequest` extension trait (`req.validate_inner()?` in handlers)                              |
| `tonic-types` | No              | Implies `tonic`. Attaches `google.rpc.BadRequest` details to validation-failure statuses so clients can parse field-level errors without scraping the message string   |

To keep the runtime `Validator` but disable CEL (removes `cel`, `chrono`,
`pastey`, and `thiserror` 1.x transitive deps):

```toml
[dependencies]
prost-protovalidate = { version = "0.7", default-features = false, features = ["reflect"] }
```

Without `cel`, standard rules (range checks, string constraints, format
validators, etc.) work normally. Messages with CEL expressions or predefined
CEL rules will produce a `CompilationError` at validation time.

For build-time-only validation (generated `impl Validate` from
`prost-protovalidate-build`), drop features entirely — the slim build keeps
only the `Validate` trait, `Violation`/`ValidationError`, and the
`validators` helpers, with **no `prost-reflect` in the dependency graph**:

```toml
[dependencies]
prost-protovalidate = { version = "0.7", default-features = false }
```

### Usage

Annotate your `.proto` files with `buf.validate` rules:

```protobuf
syntax = "proto3";

import "buf/validate/validate.proto";

message CreateUserRequest {
  string name = 1 [(buf.validate.field).string.min_len = 1];
  int32 age = 2 [(buf.validate.field).int32.gte = 18];
}
```

In your Rust code, run the validator against a generated `prost` message using the provided `validate` shortcut:

```rust
use prost_protovalidate::validate;

let request = CreateUserRequest {
    name: "Alice".to_string(),
    age: 25,
};

match validate(&request) {
    Ok(_) => println!("Validation passed!"),
    Err(e) => println!("Validation failed: {}", e),
}
```

Or cache a `Validator` instance if you need to perform multiple validations efficiently:

```rust
use prost_protovalidate::Validator;

// Creating a Validator parses and caches rules under the hood
let validator = Validator::new();
validator.validate(&request)?;
```

## Compatibility

| prost-protovalidate | protovalidate | prost | prost-reflect | MSRV |
| ------------------- | ------------- | ----- | ------------- | ---- |
| 0.7.x               | v1.3.0        | 0.14  | 0.16          | 1.86 |
| 0.6.x               | v1.2.2        | 0.14  | 0.16          | 1.86 |
| 0.5.x               | v1.1.1        | 0.14  | 0.16          | 1.86 |
| 0.4.x               | v1.1.1        | 0.14  | 0.16          | 1.86 |

## Validation Modes

Three validation modes cover different use cases:

### Compile-time validation (fastest at runtime, no CEL)

For messages with **only** standard rules (no CEL). Validators are generated
at compile time and run through monomorphized direct field access — **no
`prost-reflect` transcoding, no CEL interpreter, no dynamic dispatch** on
the hot path. Combined with `default-features = false` on
`prost-protovalidate`, the entire `cel` / `chrono` / `pastey` / `thiserror`
1.x subtree drops out of your build. Requires `prost-protovalidate-build` in
`[build-dependencies]`.

Generated code targets `prost` message types by default; select
`Builder::backend(Backend::Buffa)` when your types come from
[buffa](https://crates.io/crates/buffa) (`buffa-build` or a wrapper such as
`connectrpc-build`). With `Builder::fail_on_runtime_only(true)`, any message
the generator cannot cover fails the build instead of falling back — for
consumers that ship no runtime validator at all.

On the buffa backend, `Builder::runtime_bridge(true)` is the third option:
messages the generator cannot cover (CEL rules, unsupported shapes) receive a
generated `impl Validate` that encodes the message to wire bytes and validates
it through an embedded runtime engine — so **every** message gets a uniform
`msg.validate()`, standard rules inline and everything else through the same
conformance-tested `Validator`. The routed messages require
`prost-protovalidate` with `reflect`/`cel` enabled and run at
interpreter speed; keep `fail_on_runtime_only` when you want the slim,
CEL-free guarantee instead.

```rust
use prost_protovalidate::Validate;

msg.validate()?;
```

### Runtime validation with CEL (full conformance)

For messages with CEL expressions or mixed rules. Uses `prost-reflect`
dynamic dispatch and the CEL interpreter at runtime.

```rust
use prost_protovalidate::Validator;

let validator = Validator::new();
validator.validate(&msg)?;
```

CEL rules have the CEL standard library, the strings extension (`lowerAscii`,
`replace`, `split`, `substring`, `format`, ...) and the protovalidate
functions, as in the reference Go implementation.

One rule evaluation may perform 1 000 000 comprehension iterations (`all`,
`exists`, `map`, `filter`), nested ones included; beyond that, validation
fails with `Error::LimitExceeded`. The limit counts iterations, not time: a
function called inside a comprehension, such as `x in list`, is one iteration
whatever it scans. Where a rule scans a repeated field, bound the field with
`repeated.max_items`. `ValidatorOption::CelIterationLimit` sets the limit
(`None` removes it):

```rust
use std::num::NonZeroU64;

use prost_protovalidate::{Validator, ValidatorOption};

let validator =
    Validator::with_options(&[ValidatorOption::CelIterationLimit(NonZeroU64::new(50_000))]);
```

### Runtime validation without CEL (lightweight)

For services that don't use CEL. Disabling the `cel` feature removes `cel`,
`chrono`, `pastey`, and transitive `thiserror` 1.x deps. Pairs naturally with
compile-time validators above for a CEL-free dependency tree end to end.

```toml
[dependencies]
prost-protovalidate = { version = "0.7", default-features = false }
```

Standard rules work normally; messages with CEL rules produce a
`CompilationError`.

### Which mode for which message

| Proto rules                                    | `Validate` trait generated? | How to validate                          |
| ---------------------------------------------- | --------------------------- | ---------------------------------------- |
| Standard only (min_len, gte, email, etc.)      | Yes                         | `msg.validate()` (compile-time, fastest) |
| Time-relative timestamp (lt_now, gt_now, within)| Yes (reads `SystemTime::now()`) | `msg.validate()` (compile-time, fastest) |
| `repeated.unique` on float/double              | Yes (canonical IEEE-754 bits) | `msg.validate()` (compile-time, fastest) |
| CEL only (expressions)                         | No¹                         | `validator.validate(&msg)` (runtime)     |
| Mixed (standard + CEL)                         | No¹                         | `validator.validate(&msg)` (runtime)     |
| Nested runtime-only dependencies               | No¹                         | `validator.validate(&msg)` (runtime)     |
| No rules                                       | No                          | —                                        |

¹ On the buffa backend with `runtime_bridge(true)`, these messages **do** get a
generated `impl Validate` that delegates to the embedded runtime engine, so
`msg.validate()` works uniformly across the whole schema.

For messages with time-relative timestamp rules, the generated
`Validate::validate(&self)` impl reads `SystemTime::now()` once per call —
identical to the runtime `Validator`'s default behaviour. Tests that need
a deterministic clock must use the runtime `Validator` and override
`now_fn` on `ValidatorOptions`; the trait signature has no place to inject
a clock source.

### gRPC integration (tonic)

Enable the `tonic` feature to map validation errors to gRPC statuses:

```toml
[dependencies]
prost-protovalidate = { version = "0.7", features = ["tonic"] }
tonic = "0.14"
```

In your service handler:

```rust,ignore
use prost_protovalidate::tonic::ValidateRequest;

#[tonic::async_trait]
impl my_proto::greeter_server::Greeter for GreeterImpl {
    async fn say_hello(
        &self,
        req: tonic::Request<my_proto::HelloRequest>,
    ) -> Result<tonic::Response<my_proto::HelloReply>, tonic::Status> {
        req.validate_inner()?;
        // ... handler body ...
    }
}
```

`ValidateRequest` is implemented for unary and server-streaming handlers
(`tonic::Request<T>`). For client-streaming and bidirectional handlers
(`tonic::Request<tonic::Streaming<T>>`), validate each message inside the
per-message loop: `msg.validate().map_err(tonic::Status::from)?`.

`ValidationError` maps to `Code::InvalidArgument`. `CompilationError` /
`RuntimeError` (and the unified `Error::Compilation` / `Error::Runtime`
variants) map to `Code::Internal` with a **fixed, generic message** — the
underlying `cause` strings can contain proto field names and CEL internals
that should not be exposed to untrusted clients. Log the original error
server-side before converting if you need the full cause.

`LimitExceededError` (`Error::LimitExceeded`, see
`ValidatorOption::CelIterationLimit`) maps to `Code::InvalidArgument`, also
with a fixed message: the message itself exceeds the limit, so the same
message fails the same way on a retry.

Enabling the additional `tonic-types` feature attaches a `google.rpc.BadRequest`
detail to validation-failure statuses, with one `FieldViolation` per
violation, so clients can parse field-level errors programmatically:

```toml
[dependencies]
prost-protovalidate = { version = "0.7", features = ["tonic-types"] }
```

## Build-Time Code Generation

Add `prost-protovalidate-build` to your build dependencies:

```toml
[dependencies]
prost = "0.14"
prost-protovalidate = "0.7"

[build-dependencies]
prost-build = "0.14"
prost-protovalidate-build = "0.7"
```

In your `build.rs`:

```rust,no_run
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let descriptor_path = std::path::PathBuf::from(std::env::var("OUT_DIR")?)
        .join("file_descriptor_set.bin");

    prost_build::Config::new()
        .file_descriptor_set_path(&descriptor_path)
        .compile_protos(&["proto/service.proto"], &["proto/"])?;

    prost_protovalidate_build::Builder::new()
        .file_descriptor_set_path(&descriptor_path)?
        .compile()?;

    Ok(())
}
```

Include the generated validators alongside your prost-generated code:

```rust,ignore
include!(concat!(env!("OUT_DIR"), "/validate_impl.rs"));
```

Messages the generator cannot cover (CEL or predefined CEL rules, and
messages that transitively depend on runtime-only nested validation) are
routed by one of three modes:

- **Default** — skipped with a `cargo:warning` explaining why; validate them
  with the runtime `Validator`.
- **`fail_on_runtime_only(true)`** — the build fails instead, so a rule can
  never be silently dropped (for consumers that ship no runtime validator).
- **`runtime_bridge(true)`** (buffa backend) — a generated `impl Validate`
  delegates them to an embedded runtime engine, giving the whole schema a
  uniform `msg.validate()` including full CEL support.

## Development

Building from source requires `protoc` (the `prost-protovalidate-types` build
script compiles the vendored `buf.validate` schema). Install it via your
package manager or set the `PROTOC` environment variable to the binary path.

```bash
make pre-commit     # fmt-check + lint + test (run before committing)
make conformance    # conformance suite (requires Go)
```

## Conformance

The runtime engine passes **2886/2886 cases** of the bufbuild protovalidate test suite (v1.3.0), with no expected failures.

The harness runs with `--strict_message --strict_error`, as the reference Go
implementation does: the kind of error is compared, and violation message
text wherever the corpus states one (about 370 expectations in v1.3.0; none
for message-level CEL rules). The `upstream_messages` test covers the rest
of the standard rules: every rule id of the schema is violated and its message
checked against the template in `validate.proto`. Message text follows the
pinned `validate.proto` and changes when the pin changes.

A `float` rule value is rendered in its shortest form: `gt: 0.1` reads
`must be greater than 0.1`. CEL has no `float`, so CEL-based implementations
widen the value to `double` and print `0.10000000149011612`; the corpus
states no message with a fractional `float` value.

CEL rules, predefined ones included, are checked for two type errors when
they are compiled: selecting a field the message does not define, and calling
a member function on a scalar that none of its overloads accepts. Any other
type error is a runtime error, and only when evaluation reaches it: `&&` and
`||` can skip the failing operand.

Conformance uses a pinned upstream harness from
`github.com/bufbuild/protovalidate/tools/protovalidate-conformance`.

Pinned versions are defined in the repository root `Makefile`:

- `PROTOVALIDATE_TOOLS_VERSION`
- `PROTOVALIDATE_SCHEMA_REF`

### Upgrade playbook

1. Bump `PROTOVALIDATE_TOOLS_VERSION` and `PROTOVALIDATE_SCHEMA_REF` in `Makefile`.
   The harness needs the Go version named in the upstream `tools/go.mod`
   (1.26 for v1.3.0).
2. Sync `validate.proto` and `harness.proto` using the workflow in
   `crates/prost-protovalidate-types/SYNC.md`.
3. Build and run the tests:
   - `cargo test --all-features`

   A well-known format added upstream fails to compile in both engines until
   it is handled. A rule id added upstream fails the `upstream_messages` test
   until a sweep vector violates it, and a rule field fails the `rule_coverage` test
   until `crates/prost-protovalidate-tests/proto/parity.proto` uses it; the
   parity sweep then compares both engines on it.
4. Run conformance; fix message text in
   `crates/prost-protovalidate-types/src/rules_meta.rs` and update
   `expected_failures.yaml` with any failure that stays:
   - `make conformance`
5. Set `CONFORMANCE_TOTAL` and `CONFORMANCE_PASSED` in `Makefile` and the case
   count in both READMEs to the numbers the harness prints, then verify them:
   - `make conformance-count`
6. Run the full gate:
   - `make pre-commit`
7. Commit version bump and `expected_failures.yaml` changes together.

## License

[MIT](LICENSE-MIT) OR [Apache-2.0](LICENSE-APACHE)
