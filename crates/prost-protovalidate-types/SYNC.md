# prost-protovalidate-types schema sync

`proto/buf/validate/validate.proto` is vendored from the upstream
`bufbuild/protovalidate` GitHub repo at the ref `PROTOVALIDATE_SCHEMA_REF`
in the root `Makefile` (currently `v1.3.0`). The same target vendors the
conformance crate's `harness.proto`
(`crates/prost-protovalidate-conformance/proto/buf/validate/conformance/harness/`)
at `PROTOVALIDATE_TOOLS_VERSION`: it is the wire protocol of the harness
binary pinned by that variable.

## Sync

From the repo root:

```
make sync-schema
```

To preview a different ref without changing the `Makefile`:

```
make sync-schema PROTOVALIDATE_SCHEMA_REF=v1.2.0
```

CI runs `make sync-schema-check` on every pull request and fails if either
committed file does not match the pinned ref.

## Policy

- Do not edit `validate.proto` or `harness.proto` manually; both are
  byte-for-byte upstream copies.
- Bump `PROTOVALIDATE_SCHEMA_REF` and `PROTOVALIDATE_TOOLS_VERSION` in the
  root `Makefile` together unless a deliberate split is required. The
  conformance harness binary (`PROTOVALIDATE_TOOLS_VERSION`) carries the
  test corpus.
- Canonical violation rule ids and message text live in one place:
  `src/rules_meta.rs` in this crate. Both the runtime evaluator and the
  build-time code generator consume it, so a corpus bump that changes
  message text is applied there once. `make conformance` compares message
  text (`--strict_message`), so stale text fails the gate. The parity suite
  in `crates/prost-protovalidate-tests` (including the descriptor-driven
  sweep) then re-proves that both engines emit identical violations, and its
  `rule_coverage` test fails until every rule field of the schema is used by
  `proto/parity.proto`; `upstream_messages` fails until the sweep violates
  every rule id of the schema.
