# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.2] - 2026-12-07

- Fixed incremental sponge padding when a custom delimited suffix uses the
  last bit of a rate block. Added reference vectors around that boundary.

## [1.0.1] - 2026-12-02

- SHA3-256, SHA3-512, SHAKE128 and SHAKE256 clear their local sponge after
  producing output. Keccak-f[1600] clears its three round scratch arrays.
  Incremental callers can clear their own state with
  `SHA3.Wipe.Wipe_Sponge_State` after the final squeeze.
- The test executable reports failure through its exit status. The CAVP
  runner checks vector lengths, rejects empty or incomplete input and
  reads the fixed input lengths in NIST SHAKE variable-output files.

For incremental use, select `SHA3_Domain` or `SHAKE_Domain` for the
corresponding standard mode. A custom suffix with its high bit set can
produce incorrect padding in the last byte of a rate block. A zero suffix
has no delimiter bit.

## [1.0.0] - 2026-05-06

First stable release. The public API contract is now stable; future
1.x releases will preserve backward compatibility per SemVer.

This release rolls up the v0.2.0 and v0.3.0-pre entries below into
the 1.0 stability commitment. Net additions vs. v0.1.0:

- `gnatprove --level=2` in CI (147/147 obligations discharged at
  level 2; v0.1.0 documented level 1 only).
- `SHA3.Wipe` zeroisation helpers (`Wipe_Sponge_State`,
  `Wipe_Byte_Array`) with `Inline => False` bodies so the optimiser
  cannot prove the writes dead at -O2 without LTO.
- NIST CAVP cross-validation: a hand-curated CAVS-format vector
  subset under `cavp/vectors/` runs in CI, plus an opt-in fetch of
  the full NIST archive.
- `-fstack-usage` GPR switch + `scripts/stack_summary.sh`. Worst-
  case stack ~640 B (one-shot API → Permute), documented in
  SECURITY.md.

### Breaking changes from v0.1.0

None. The streaming `Init / Absorb / Squeeze` and one-shot
`SHA3_256 / SHA3_512 / SHAKE128 / SHAKE256` APIs are byte-identical
to v0.1.0.

### Verified
- **147/147 SPARK level=2 obligations** discharged, zero
  `pragma Assume`, zero unproved VCs.
- 35 unit tests + the bundled CAVP subset pass in CI.

## [0.3.0-pre] - 2026-05-06

### Added

- **NIST CAVP corpus integration in CI**: `cavp/vectors/` ships a
  hand-curated subset of CAVS-format ShortMsg test vectors for
  SHA3-256, SHA3-512, SHAKE128, SHAKE256 (verified against the
  FIPS 202 reference values). The CI workflow's new `cavp` job runs
  the bundled subset on every push/PR, then optionally fetches the
  full upstream NIST archive (~2 MB) and exercises the full
  ShortMsg corpus; upstream failure is non-fatal.

The bundled subset doubles as a regression check that the
implementation matches FIPS 202 outputs end-to-end, complementing
the round-trip tests in `test_sha3.adb` (which only exercise
internal consistency).

## [0.2.0] - 2026-05-06

### Added

- **`SHA3.Wipe`** — caller-facing zeroisation helpers
  (`Wipe_Sponge_State`, `Wipe_Byte_Array`). Bodies in a separate
  compilation unit with `Inline => False` so the optimizer cannot
  prove the writes dead at -O2 without LTO. Used by ML-KEM and
  SLH-DSA to clear absorbed-secret-seed bytes before scope end.
- **`cavp/cavp_runner`** — NIST CAVP `.rsp` cross-validation harness
  parsing the standard CAVS-format vector files (ShortMsg, LongMsg,
  VariableOut) for sha3_256 / sha3_512 / shake128 / shake256.
  Smoke-tested against the published empty-message and "abc"
  reference values; the README documents the full CAVP corpus
  fetch.
- **CI workflow** running build + tests + `gnatprove --level=2` on
  every push/PR.
- **`-fstack-usage`** GPR switch + `scripts/stack_summary.sh`. Stack
  budget now documented in SECURITY.md (worst-case ~640 B).

### Changed

- SECURITY.md: documents the `Wipe` helpers and the LTO caveat
  for memory-erasure callers.

## [0.1.0] - 2026-05-06

Initial release.

### Added

- **Keccak-f[1600] permutation** (`SHA3.Keccak.Permute`) with the FIPS 202
  round constants and ρ rotation offsets.
- **Sponge construction** (`Init` / `Absorb` / `Squeeze`) supporting any rate
  in 1 .. 199 bytes, parameterised at runtime via `Init`.
- **One-shot APIs**: `SHA3_256`, `SHA3_512`, `SHAKE128`, `SHAKE256`.
- **`pragma Pure`** — stateless, no global state, no heap allocation.
- **`Always_Terminates => True`** on all public subprograms (verified, not
  asserted).
- **NIST KAT vectors** + Python `hashlib` differential vectors — 35 test
  cases, all pass.
- **SPARK level 1 proof** — 147/147 proof obligations discharged
  (CVC5 91% / Z3 8% / trivial 1%). Zero `pragma Assume`. Zero unproved VCs.

### Status of out-of-scope items

- Constant-time execution: not empirically verified. See
  [SECURITY.md](SECURITY.md).
- FIPS 140-3 validation: not validated.
- SHA3-224 and SHA3-384: not implemented.

[0.1.0]: https://github.com/b-erdem/sha3_ada/releases/tag/v0.1.0
