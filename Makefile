.PHONY: fmt fmt-check lint test test-no-cel bench bench-build check doc doc-all pre-commit publish-dry publish clean \
       conformance-build conformance-harness conformance conformance-verbose conformance-count \
       sync-schema sync-schema-check

fmt:
	cargo fmt --all

fmt-check:
	cargo fmt --all -- --check

lint:
	cargo clippy --all-targets --all-features -- -D warnings
	cargo clippy --all-targets -p prost-protovalidate --no-default-features -- -D warnings
	cargo clippy --all-targets -p prost-protovalidate --no-default-features --features reflect -- -D warnings
	cargo clippy --all-targets -p prost-protovalidate --no-default-features --features tonic -- -D warnings
	cargo deny check

test:
	cargo test --all-features

test-no-cel:
	cargo test -p prost-protovalidate --no-default-features
	cargo test -p prost-protovalidate --no-default-features --features reflect
	cargo test -p prost-protovalidate-tests --no-default-features
	cargo test -p prost-protovalidate --no-default-features --features tonic

bench:
	cargo bench --all-features -p prost-protovalidate

bench-build:
	cargo bench --no-run --all-features -p prost-protovalidate

check:
	cargo check --all-targets --all-features

doc:
	RUSTDOCFLAGS=-Dwarnings cargo doc --no-deps --all-features
	RUSTDOCFLAGS=-Dwarnings cargo doc --no-deps -p prost-protovalidate --no-default-features

doc-all:
	cargo doc --no-deps --all-features --document-private-items

pre-commit: fmt-check lint test test-no-cel bench-build doc
	@echo "All checks passed"

# Workspace publish (cargo >= 1.90). Cargo topologically sorts publishable
# crates and treats internal workspace siblings as virtually published during
# verification, so dry-run works correctly even on a bumped workspace.
publish-dry:
	cargo publish --workspace --dry-run

publish:
	cargo publish --workspace

# Pinned upstream versions. The harness binary and harness.proto (its wire
# protocol) follow PROTOVALIDATE_TOOLS_VERSION; validate.proto follows
# PROTOVALIDATE_SCHEMA_REF. Bump together unless a deliberate split is required.
PROTOVALIDATE_TOOLS_VERSION ?= v1.3.0
PROTOVALIDATE_SCHEMA_REF ?= v1.3.0

UPSTREAM_RAW = https://raw.githubusercontent.com/bufbuild/protovalidate
SCHEMA_DEST  = crates/prost-protovalidate-types/proto/buf/validate/validate.proto
SCHEMA_URL   = $(UPSTREAM_RAW)/$(PROTOVALIDATE_SCHEMA_REF)/proto/protovalidate/buf/validate/validate.proto
HARNESS_DEST = crates/prost-protovalidate-conformance/proto/buf/validate/conformance/harness/harness.proto
HARNESS_URL  = $(UPSTREAM_RAW)/$(PROTOVALIDATE_TOOLS_VERSION)/proto/protovalidate-testing/buf/validate/conformance/harness/harness.proto

# Re-vendor validate.proto and harness.proto from the pinned upstream tags.
# Override a ref ad-hoc: `make sync-schema PROTOVALIDATE_SCHEMA_REF=v1.2.0`.
sync-schema:
	curl -fsSL "$(SCHEMA_URL)" -o "$(SCHEMA_DEST)"
	curl -fsSL "$(HARNESS_URL)" -o "$(HARNESS_DEST)"

# Used by CI: fetch both files into a temp file and fail if a committed copy
# differs or a fetch fails. Does not touch the working tree.
sync-schema-check:
	@tmp="$$(mktemp)"; status=0; \
	for pair in "$(SCHEMA_URL) $(SCHEMA_DEST)" "$(HARNESS_URL) $(HARNESS_DEST)"; do \
		set -- $$pair; \
		if ! curl -fsSL "$$1" -o "$$tmp"; then echo "fetch failed: $$1"; status=1; \
		elif ! diff -u "$$2" "$$tmp"; then echo "drift: $$2 differs from $$1"; status=1; fi; \
	done; \
	rm -f "$$tmp"; exit $$status

# Conformance tests use a pinned upstream protovalidate harness binary and
# compare violation message text and error kind, as the reference Go
# implementation does.
#
# Both binaries are installed into target/bin of this repository, so the
# recipes do not depend on where cargo keeps its build directory.
CONFORMANCE_BIN = target/bin
CONFORMANCE_HARNESS = $(CONFORMANCE_BIN)/protovalidate-conformance$(shell go env GOEXE)
CONFORMANCE_EXECUTOR = $(CONFORMANCE_BIN)/prost-protovalidate-conformance
CONFORMANCE_REPORT = target/conformance-report.json
EXPECTED_FAILURES = crates/prost-protovalidate-conformance/expected_failures.yaml
# --timeout: the harness default of 5s per suite is a guard against a hung
# executor. A suite takes under 1s, but the first launch of a freshly linked
# binary on a busy machine exceeded 5s on Windows (2026-12-09, 3 of 6 runs
# right after a build).
CONFORMANCE_RUN = $(CONFORMANCE_HARNESS) --strict_message --strict_error --timeout 60s --expected_failures $(EXPECTED_FAILURES)
# Cases in the pinned corpus and how many of them pass; the difference is the
# content of $(EXPECTED_FAILURES). Update together with the pin.
CONFORMANCE_TOTAL ?= 2886
CONFORMANCE_PASSED ?= 2886

conformance-build:
	cargo install --quiet --path crates/prost-protovalidate-conformance --root target --no-track --force --locked

# Exported by make, so the install location does not depend on the recipe shell.
conformance-harness: export GOBIN = $(abspath $(CONFORMANCE_BIN))
conformance-harness:
	go install github.com/bufbuild/protovalidate/tools/protovalidate-conformance@$(PROTOVALIDATE_TOOLS_VERSION)

conformance: conformance-build conformance-harness
	$(CONFORMANCE_RUN) $(CONFORMANCE_EXECUTOR)

conformance-verbose: conformance-build conformance-harness
	$(CONFORMANCE_RUN) -v $(CONFORMANCE_EXECUTOR)

# Used by CI: run the suite with a JSON report (harness v1.3.0 or newer) and
# fail unless the report holds exactly the expected counts and every case
# count stated in the READMEs equals them.
conformance-count: conformance-build conformance-harness
	$(CONFORMANCE_RUN) --report_json $(CONFORMANCE_REPORT) $(CONFORMANCE_EXECUTOR)
	@want="$(CONFORMANCE_PASSED)/$(CONFORMANCE_TOTAL)"; \
	passed="$$(grep -c '"outcome":[[:space:]]*"passed"' "$(CONFORMANCE_REPORT)")"; \
	total="$$(grep -c '"outcome":' "$(CONFORMANCE_REPORT)")"; \
	[ "$$passed/$$total" = "$$want" ] || { echo "conformance: report has $$passed/$$total, expected $$want"; exit 1; }; \
	for doc in README.md README.es-ES.md; do \
		stated="$$(grep -oE '[0-9]{3,}/[0-9]{3,}' "$$doc" | sort -u | tr '\n' ' ')"; \
		[ "$$stated" = "$$want " ] || { echo "conformance: $$doc states '$$stated', expected '$$want'"; exit 1; }; \
	done; \
	echo "conformance: $$want cases passed"

clean:
	cargo clean
