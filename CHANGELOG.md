# Unreleased

- Build against secp256k1 with owned, non-`Copy` secret keys and explicit-context signing.
- Take the secret key by reference in `RangeProof::new` and `RangeProof::rewind`. `rewind` erases its own buffers for the opened blinding factor and message on every return.
- Add `SecretTweak`, an owned blinding factor that erases itself when dropped: `from_secret_bytes` (zero is valid), `to_secret_bytes`, `new` under `rand`, `FromStr`, serde under `serde`, `Clone`, constant-time equality and a constant `Debug`. It has no `Copy`, `Hash`, ordering or text formatting. `Tweak` stays for public scalars.
- Take blinding factors as `&SecretTweak` in `Generator::new_blinded`, `PedersenCommitment::new`, `RangeProof::new`, `compute_adaptive_blinding_factor` and `SurjectionProof::new`, whose domain is now `&[(Generator, Tag, SecretTweak)]`. `compute_adaptive_blinding_factor` returns a `SecretTweak`, and `Opening::blinding_factor` is one.
- `CommitmentSecrets` holds `SecretTweak` factors, no longer implements `Copy`, and prints a constant `Debug`.

# 0.11.0 - 2024-07-09

- Update upstream to 6152622613fdf1c5af6f31f74c427c4e9ee120ce

# 0.10.1 - 2024-01-10

- Fix compilation when `cfg(fuzzing)` is set

# 0.10.0 - 2024-01-02

- update `secp256k1` to 0.28.0
- update `secp256k1-sys` to 0.9.0
- update `hashes` to 0.13.0
- rename `bitcoin_hashes` feature to `hashes`
- bump MSRV to 1.56.1

# 0.9.2 - 2023-07-18

- Impl `Ord` for `RangeProof`, `SurjectionProof` and `PedersenCommitment`

# 0.9.1 - 2023-06-09

- Add `Hash` derive to `Tweak`

# 0.9.0 - 2023-06-08

- Rename `use-serde` to `serde` and `use-rand` to `rand`
- Remove unused `unstable` feature
- Add `PartialOrd`, `Ord` and `Hash` back to `Tweak`

# 0.8.0 - 2023-04-13

- Increment MSRV to 1.48.0
- Increment `secp256k1` dependency to 0.27.0
- Update upstream to 1d256089004a19bdbead7c5676e52c8e07b09fce

# 0.7.0 - 2022-09-27

- Increment MSRV to 1.41.1 and edition to 2018
- ffi: fix signature of whitelist_sign
- Update secp256k1 to 0.24.0 and update deprecated functions
- Fix RangeProof and SurjectionProof from_str

# 0.6.0 - 2022-03-28

- Update secp256k1 to 0.22.1
- Updates upstream to 725d895fc54cf82da1c2a9c69048656405da556d
- Comment out WASM build

# 0.5.0 - 2021-10-22

- Encrypt ECDSA adaptor signatures in release builds. Previously encryption returned just zero bytes.
- Add support for "whitelist" ring signatures of libsecp256k1-zkp.
- Rename `secp256k1_zkp::bitcoin_hashes` module to `secp256k1_zkp::hashes`.
- Rename feature `hashes` to `bitcoin_hashes` to align with `rust-secp256k1`.
- Implement `serde::{Serialize, Deserialize}` for `EcdsaAdaptorSignature`.

# 0.4.0 - 2021-05-04

- Changed several zkp APIs to use `Tweak` type instead of `SecretKey` type to allow modelling of zero tweaks.
- Introduce `Generator::new_unblinded` and `PedersenCommitment::new_unblinded` APIs

# 0.3.0 - 2021-04-19

- Add ECDSA adaptor signatures

# 0.2.1 - 2021-04-13

- Fix bug in Pedersen Commitment deserialization.

# 0.2.0 - 2021-01-06

- Completely replaced with https://github.com/comit-network/rust-secp256k1-zkp/ which has
  bindings for generators, pedersen commitments and range proofs

# 0.1.0 - 2019-06-03

- Initial release with bindings to Schnorr signatures
