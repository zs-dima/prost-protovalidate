# Benchmark Baseline

Command used:

```bash
cargo bench -p prost-protovalidate --all-features
```

Date: 2026-12-09 (`rustc 1.100.1`, `cel` 0.16.1, Windows 11 x86-64)

`transcode_to_dynamic` reports MiB/s of encoded wire bytes
(`prost::Message::encoded_len`). `format_validators` reports MiB/s of input
string bytes. `validate_end_to_end` and `validate_convenience` report
elements (messages) per second. Ranges are the bounds criterion prints.

## Message-level benchmarks

| Benchmark                           | Time range          | Throughput range          |
| ----------------------------------- | ------------------- | ------------------------- |
| `transcode_to_dynamic/small`        | 200-211 ns          | 9.05-9.54 MiB/s           |
| `transcode_to_dynamic/medium`       | 1.74-1.85 µs        | 39.2-41.7 MiB/s           |
| `validate_end_to_end/cached_small`  | 383-415 ns          | 2.41-2.61 Melem/s         |
| `validate_end_to_end/cached_medium` | 513-614 ns          | 1.63-1.95 Melem/s         |
| `validate_end_to_end/cold`          | 5.12-5.6 ms         | 178-195 elem/s            |
| `validate_convenience/bool_rules`   | 359-369 ns          | 2.71-2.78 Melem/s         |

## Format validators

Each public validator in [`prost_protovalidate::validators`](crates/prost-protovalidate/src/validators.rs)
is benched on a valid and an invalid input.

| Benchmark                                           | Time range          | Throughput range          |
| --------------------------------------------------- | ------------------- | ------------------------- |
| `format_validators/email_valid`                     | 146-171 ns          | 89.3-104 MiB/s            |
| `format_validators/email_invalid`                   | 51.1-63.1 ns        | 181-224 MiB/s             |
| `format_validators/hostname_valid`                  | 121-127 ns          | 112-118 MiB/s             |
| `format_validators/hostname_invalid`                | 84.5-89.9 ns        | 138-147 MiB/s             |
| `format_validators/ip_valid_v4`                     | 38.6-39.5 ns        | 266-272 MiB/s             |
| `format_validators/ip_valid_v6`                     | 80.8-82.2 ns        | 128-130 MiB/s             |
| `format_validators/ip_invalid`                      | 60.5-61.7 ns        | 232-236 MiB/s             |
| `format_validators/ipv4_valid`                      | 23.8-24.7 ns        | 309-320 MiB/s             |
| `format_validators/ipv4_invalid`                    | 13.2-13.7 ns        | 208-217 MiB/s             |
| `format_validators/ipv6_valid`                      | 37.3-40.9 ns        | 69.9-76.7 MiB/s           |
| `format_validators/ipv6_invalid`                    | 32.5-33.5 ns        | 228-235 MiB/s             |
| `format_validators/uri_valid`                       | 186-189 ns          | 141-143 MiB/s             |
| `format_validators/uri_invalid`                     | 21.1-21.6 ns        | 398-406 MiB/s             |
| `format_validators/uri_ref_valid`                   | 55.2-56.1 ns        | 153-156 MiB/s             |
| `format_validators/uri_ref_invalid`                 | 17.3-18.7 ns        | 459-497 MiB/s             |
| `format_validators/uuid_valid`                      | 261-287 ns          | 120-132 MiB/s             |
| `format_validators/uuid_invalid`                    | 1.6-1.82 ns         | 16.3-18.6 GiB/s           |
| `format_validators/tuuid_valid`                     | 65.2-69 ns          | 442-468 MiB/s             |
| `format_validators/tuuid_invalid`                   | 1.55-1.66 ns        | 20.2-21.7 GiB/s           |
| `format_validators/ulid_valid`                      | 56.8-58.7 ns        | 423-437 MiB/s             |
| `format_validators/ulid_invalid`                    | 49.4-49.8 ns        | 497-502 MiB/s             |
| `format_validators/host_and_port_valid`             | 130-132 ns          | 115-117 MiB/s             |
| `format_validators/host_and_port_invalid`           | 27.3-28 ns          | 374-385 MiB/s             |
| `format_validators/ip_prefix_valid`                 | 37.5-39.3 ns        | 340-356 MiB/s             |
| `format_validators/ip_prefix_invalid`               | 81-84.7 ns          | 158-165 MiB/s             |
| `format_validators/ipv4_prefix_valid`               | 33-34 ns            | 280-289 MiB/s             |
| `format_validators/ipv4_prefix_invalid`             | 34.4-35.2 ns        | 271-277 MiB/s             |
| `format_validators/ipv6_prefix_valid`               | 65.3-72.7 ns        | 170-190 MiB/s             |
| `format_validators/ipv6_prefix_invalid`             | 70.1-72.8 ns        | 183-190 MiB/s             |
| `format_validators/http_header_name_valid`          | 17.4-17.9 ns        | 638-658 MiB/s             |
| `format_validators/http_header_name_invalid`        | 7.56-7.77 ns        | 1.2-1.23 GiB/s            |
| `format_validators/http_header_value_valid`         | 17.9-18.2 ns        | 1.23-1.25 GiB/s           |
| `format_validators/http_header_value_invalid`       | 5.09-5.3 ns         | 2.64-2.74 GiB/s           |
| `format_validators/fieldmask_covers_exact`          | 7.22-7.36 ns        | 1.26-1.29 GiB/s           |
| `format_validators/fieldmask_covers_subpath`        | 6.97-7.21 ns        | 2.32-2.41 GiB/s           |
| `format_validators/fieldmask_covers_reject_partial` | 4.78-4.94 ns        | 1.51-1.56 GiB/s           |

## Notes

- 42 benchmarks: 2 transcode, 36 format validators, 3 end-to-end,
  1 convenience.
- Numbers depend on hardware, OS and compiler. Use this file as a regression
  baseline, not as a performance target.
- Invalid inputs are usually faster than valid ones: a validator stops at the
  first disqualifying character.
- The `criterion` dependency has `default-features = false`, so no plots or
  HTML reports are generated.
