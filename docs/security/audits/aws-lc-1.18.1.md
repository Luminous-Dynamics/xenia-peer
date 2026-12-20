# AWS-LC 1.18.1 / aws-lc-sys 0.45.0 dependency remediation review

**Review type:** local maintainer, version-specific source-delta review  
**Previous lock:** aws-lc-rs 1.17.3 / aws-lc-sys 0.43.0  
**New lock:** aws-lc-rs 1.18.1 / aws-lc-sys 0.45.0  
**Purpose:** remove the vulnerable padded block-cipher decryption implementation from Xenia's transitive Rustls TLS provider  
**Review limitation:** this is not an independent third-party cryptographic audit, FIPS validation, or a fresh audit of the entire AWS-LC implementation.

## Affected dependency path and disposition

Xenia's network dependency graph selects AWS-LC through the Rustls provider path (including reqwest's Rustls TLS configuration). The previous lock selected aws-lc-rs 1.17.3 and aws-lc-sys 0.43.0. The patched lock selects aws-lc-rs 1.18.1 and aws-lc-sys 0.45.0, and records the additional untrusted 0.7.1 dependency required by aws-lc-rs 1.18.1 while retaining untrusted 0.9.0 for ring and rustls-webpki.

The lockfile checksums were checked against the crates.io index:

- aws-lc-rs 1.18.1: b281d307588d634de920874890732659e2e7672f72b5e10e81badc1a8a83621e
- aws-lc-sys 0.45.0: 9bff6c3b54fad79a2e60b8102caf565819711497c1f5f092f49508e2f5c31b27
- untrusted 0.7.1: a156c684c91ea7d62626509bce3cb4e1d9ed5c4d978f7b4352658f96a4c26b4a

The existing untrusted 0.9.0 package remains for its other reverse dependencies. Cargo must keep these versions distinct; the lockfile explicitly qualifies both dependency edges.

## Security advisory and exact fix

AWS's security bulletin CVE-2026-134056 / GHSA-xv35-xp83-5wrf / GHSA-h63c-583w-4qfw identifies an out-of-bounds write in padded block-cipher decryption. It lists aws-lc-rs versions >=1.8.0 and <1.17.4, plus 1.18.0, as affected, and aws-lc-sys versions below 0.45.0 as affected. AWS lists aws-lc-rs 1.17.4 / 1.18.1 and aws-lc-sys 0.45.0 as fixed. The newer Rustls webpki dependency path requires aws-lc-rs ^1.18, so 1.18.1 is the compatible patched line for the current graph.

The underlying AWS-LC change was reviewed in merged upstream PR aws/aws-lc#3460, with the equivalent FIPS code change in aws/aws-lc#3461. In EVP_DecryptUpdate, the final candidate padded block is withheld from the caller's output buffer and processed into the cipher context's internal final-block buffer. The returned out_len remains the number of bytes available to the caller. The patch also makes the documented output contract explicit.

The upstream regression test DecryptUpdateWritesOnlyReportedBytes uses canary-filled output buffers across AES CBC/ECB and 3DES CBC, varied input lengths, and single-shot and fragmented update chunk sizes. It checks that bytes after out_len remain unchanged. The corresponding encryption-side canary test protects the output-range contract on which the decrypt fix depends.

The Rust wrapper packaging update is in aws-lc-rs#1220, which publishes aws-lc-sys 0.45.0. aws-lc-rs#1224 publishes 1.18.1 and includes complementary canary coverage in aws-lc-rs/src/cipher/streaming.rs. That test code refills canary bytes after each output slice and verifies no writes extend beyond the provided slice. The 1.18.1 release notes also document fail-closed validation for inconsistent IV contexts, AEAD buffer growth, HKDF algorithm selection, ECDH secret zeroization on fallible paths, and RSA digest/parameter mismatch.

## Review findings

1. **The advisory's unsafe output-boundary condition is addressed upstream.** The core C patch withholds the candidate final block rather than writing it into the caller's output and copying it afterward. This directly addresses the buffer-overrun condition described in the bulletin.
2. **The fix has regression coverage at both C and Rust wrapper layers.** Canary-based tests exercise fragmented updates and minimum documented buffer sizes; this is stronger evidence than relying only on successful round-trip tests.
3. **The patch clarifies the API contract.** out_len is the boundary of bytes written by successful update calls; callers can use the documented minimum output buffer rather than relying on excess capacity.
4. **The lock update is version-pinned.** The lockfile uses the exact published crate checksums and records the additional untrusted version required by the updated Rust wrapper.
5. **The 1.18.1 release contains other API hardening.** The reviewed release notes describe stricter AEAD growth checks, IV-context validation, ECDH zeroization, and RSA digest consistency. These are fail-closed changes for inconsistent inputs, not a claim that Xenia uses every affected API.

## Scope limits and remaining qualification

- This review does not independently audit AWS-LC's cryptographic primitives, assembly implementations, the full native C codebase, or all Rust wrapper unsafe code.
- It does not establish FIPS 140 validation. The normal Xenia lock selects aws-lc-sys; it does not enable the optional aws-lc-fips-sys feature.
- The local environment did not execute AWS-LC's full upstream test suite. Upstream PRs and release artifacts are the source evidence for the patch and canary regression coverage.
- Xenia CI must still verify locked resolution, the Nix vendor build, Rustls/TLS integration, cargo-deny advisories, cargo-vet consistency, cross-platform builds, and the exact final commit.
- Future AWS-LC version upgrades require a new version-specific review. This disposition must not be treated as blanket approval for future versions.

## Primary source records

- AWS security bulletin CVE-2026-134056: https://aws.amazon.com/security/security-bulletins/2026-196-aws/
- AWS-LC EVP_DecryptUpdate correction: https://github.com/aws/aws-lc/pull/3460
- AWS-LC FIPS EVP_DecryptUpdate correction: https://github.com/aws/aws-lc/pull/3461
- aws-lc-sys 0.45.0 packaging: https://github.com/aws/aws-lc-rs/pull/1220
- aws-lc-rs 1.18.1 release: https://github.com/aws/aws-lc-rs/releases/tag/v1.18.1
- aws-lc-rs 1.18.1 release preparation: https://github.com/aws/aws-lc-rs/pull/1224
- crates.io aws-lc-rs 1.18.1: https://crates.io/crates/aws-lc-rs/1.18.1
- crates.io aws-lc-sys 0.45.0: https://crates.io/crates/aws-lc-sys/0.45.0
