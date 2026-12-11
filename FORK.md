# Fork record

This `patch-f630a10d` branch is a linear series above upstream `f630a10d52097c61ba74c59faf2302c5001f463c`.

## Carried series

- `cfc9bd9498620c7f89dd99395ccd40bbbcf4da9e` adds infallible `Generator::h_xonly` for the fixed generator H, including its native accessor in `secp256k1-zkp-sys/depend/generator.h.patch` and `secp256k1-zkp-sys/depend/generator_main_impl.h.patch`.
- `5c871e85ef55b45d05214d876e5dd5325e293c3a` selects one Git source for the secp crates, keeps this crate's `global-context` without forwarding the secp feature that source removed, and removes `global-context-less-secure`, so a no-randomization feature name cannot silently mean its opposite.
- `d75d1bdfadce721b5309c8b1142f8d2c72edd858` disables secp's default features so the alloc-only build does not pull in std and getrandom, and stops running the fixed-generator table test under the fuzz configuration, whose x-only serialization copies stored bytes.
- `deec72e9e43410ba4cfcc61d87b46c4baa687385` moves the secp crates to the secp fork's owned-secret revision, borrows owned secret keys at range-proof boundaries and uses borrowed secret addition in whitelist tests, avoiding a public scalar conversion or an implicit copy.
- `7aa8a5922bfc7f72860617a6fb3696b0a47c23fe` introduces owned, erasing `SecretTweak` for blinding factors and borrows it in generator, commitment and proof operations; the public `Tweak` remains for public scalars.
- `82bf440ae43747589247e4e3c8e4e42e601e3add` erases `RangeProof::rewind`'s message buffer on every return, erases `SecretTweak::from_secret_bytes` input on both return arms, adds `SecretTweak` equality through a crate-private full-array comparator in `src/zkp/generator.rs` so factors compare without exporting their bytes, and removes `CommitmentSecrets`'s `Drop`, which erased nothing and blocked moving a factor out.
- `4d3bbe6a0143330377ab4e7006fda39e1d149768` moves both secp package pins in `Cargo.toml` and `Cargo-recent.lock` to `8e970eb7d90277a67349b8e35c472e2c62da0973`, the secp fork's series above upstream `ddac26e8`, so both packages use one source.

## Bundled source and notices

`secp256k1-zkp-sys/depend/secp256k1-HEAD-revision.txt` records the bundled C base `10366dbbbfeb11457f2aae3b23e154ab7d6a1fe4`; `secp256k1-zkp-sys/vendor-libsecp.sh` applies the native patches before symbol prefixing, including the two fixed-generator patches, so this is not an untouched copy of the C base.

The root `LICENSE` and crate manifests state CC0-1.0; `secp256k1-zkp-sys/depend/secp256k1/COPYING` retains the bundled C's MIT permission and notice, with source-local notices left in the bundled tree.

## Limits

`Generator::h_xonly` in `src/zkp/generator.rs:303-315` converts the native x-only key to the secp fork's FFI type: both Rust types are `#[repr(C)]` 64-byte arrays (`secp256k1-zkp-sys/src/lib.rs:65-68` and the secp fork's `secp256k1-sys/src/lib.rs:310-313`). This crate's bundled C stores H in `secp256k1_generator_h_xonly` (`secp256k1-zkp-sys/depend/secp256k1/src/modules/generator/main_impl.h:51-55`) through `pubkey_save` (`secp256k1-zkp-sys/depend/secp256k1/src/secp256k1.c:250-252`), which writes the 64-byte `ge_storage` through `ge_to_bytes` (`secp256k1-zkp-sys/depend/secp256k1/src/group_impl.h:999-1009`); the extrakeys module is not built here. The secp fork saves and loads x-only keys in the same storage form (`secp256k1-sys/depend/secp256k1/src/modules/extrakeys/main_impl.h:18-27`, `secp256k1-sys/depend/secp256k1/src/secp256k1.c:212-220` and `secp256k1-sys/depend/secp256k1/src/group_impl.h:977-995`). The saved layouts match when the two C builds select the same field backend; both trees select it through `src/util.h` and `src/field.h` in their bundled C. The build scripts do not enforce matching compiler flags across the two crates.

On 2026-12-11, a stable-toolchain build for x86_64-unknown-linux-gnu of tree `806bd889bfb45293db0d1bb9942fa8f392c58b08`, the tree of `4d3bbe6a0143330377ab4e7006fda39e1d149768`, with secp `8e970eb7d90277a67349b8e35c472e2c62da0973` invoked `cc` for both native crates without a `USE_FORCE_WIDEMUL` definition, and that `cc`, queried for its predefined macros, defined `__SIZEOF_INT128__` as 16. The secp fork's `secp256k1-sys/depend/secp256k1/src/util.h:309-338` and this crate's `secp256k1-zkp-sys/depend/secp256k1/src/util.h:330-359` therefore select `SECP256K1_WIDEMUL_INT128`, and `secp256k1-sys/depend/secp256k1/src/field.h:40-43` and `secp256k1-zkp-sys/depend/secp256k1/src/field.h:40-43` select the 5x52 backend. This observation covers that build and target, not differently configured builds.

`SecretTweak::PartialEq` uses the full-array accumulator and volatile read in `src/zkp/generator.rs`, designed for constant-time comparison; this source form is not a compiler-wide timing guarantee or a claim about every other operation.

`RangeProof::rewind` clears its own message buffer before return, while the returned `Opening::message` belongs to its caller. The series adds no clear to the bundled zkp C: its hash, nonce and arithmetic states, those of range-proof creation included, are as in the C base.

The Rust erasures overwrite an owned factor's final location when it is dropped and named local buffers on ordinary exits; they do not reach copies left by moves or other compiler-created copies, or buffers on an unwinding path.
