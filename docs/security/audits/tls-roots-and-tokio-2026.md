# TLS trust-store and Tokio LTS dependency delta review

**Review date:** 2026-12-18  
**Scope:** Exact Cargo.lock updates in this PR.  
**Disposition:** Version-specific local maintainer review for the listed versions only. This is not an external audit and does not approve future releases.

## Packages and lockfile deltas

| Package | Previous | Selected | Purpose |
|---|---:|---:|---|
| rustls-webpki | 0.103.13 | 0.103.17 | Reject certificate paths containing distrusted emSign SPKIs |
| webpki-roots | 1.0.9 | 1.0.12 | Remove retired/distrusted TLS trust anchors |
| webpki-root-certs | 1.0.9 | 1.0.12 | Keep DER certificate bundle in sync with webpki-roots |
| tokio | 1.53.0 | 1.53.4 | Include the 1.53 LTS I/O-safety fix and subsequent 1.53 patch updates |

All four versions are non-yanked in the crates.io index and satisfy the workspace Rust 1.94 MSRV. The existing lockfile's transitive versions already satisfy the updated semver requirements: mio 1.2.2, socket2 0.6.5, tokio-macros 2.7.1 and rustls-pki-types 1.15.0. No additional direct dependency or manifest constraint is introduced.

## rustls-webpki 0.103.13 -> 0.103.17

Upstream PR [rustls/webpki#546](https://github.com/rustls/webpki/pull/546) added an explicit distrusted-SPKI list and checks it during certificate-path construction. The verifier returns a dedicated `CertDistrusted` error if the path contains one of the listed public keys, including the relevant trust-anchor check. The release adds eight eMudhra SPKI encodings and regression tests. This addresses the certificate-path acceptance issue described by [RUSTSEC-2026-0382](https://rustsec.org/advisories/RUSTSEC-2026-0382).

The 0.103.17 crate retains the 0.103.16 distrust fix and the same normal dependency surface in the crates.io index (aws-lc-rs/ring optional crypto backends, rustls-pki-types and untrusted). No Xenia-specific verifier override or trust bypass is added.

## webpki-roots / webpki-root-certs 1.0.9 -> 1.0.12

The paired upstream projects publish the same trust-bundle generation as a `TrustAnchor` list and a DER certificate bundle. The reviewed release sequence is:

- [PR #133](https://github.com/rustls/webpki-roots/pull/133), 1.0.10: removes emSign ECC Root CA - G3, addressing the eMudhra distrust event tracked by [RUSTSEC-2026-0381](https://rustsec.org/advisories/RUSTSEC-2026-0381) and [RUSTSEC-2026-0383](https://rustsec.org/advisories/RUSTSEC-2026-0383).
- [PR #136](https://github.com/rustls/webpki-roots/pull/136), 1.0.11: removes emSign Root CA - C1 and emSign ECC Root CA - C3.
- [PR #139](https://github.com/rustls/webpki-roots/pull/139), 1.0.12: tracks further Mozilla/CCADB trust-anchor retirements, including DigiCert Trusted Root G4, QuoVadis Root CA 1 G3, QuoVadis Root CA 3 G3, Buypass Class 2/3 and Certigna Root CA.

This reduces the bundled trust surface to roots that remain in the upstream Mozilla/CCADB dataset. It is a deliberate trust-store policy update, not a compatibility-neutral refresh: peers relying exclusively on a removed root may no longer validate. Such a chain should be corrected at its issuer or trust configuration; Xenia must not add an application-level bypass.

## Tokio 1.53.0 -> 1.53.4 (LTS line)

Upstream [tokio-rs/tokio#8587](https://github.com/tokio-rs/tokio/pull/8587), included in Tokio 1.53.3 and later 1.53 LTS patches, documents the file-descriptor ownership invariant for `AsyncFd`. The formerly safe `new`, `with_interest`, `try_new` and `try_with_interest` constructors are deprecated; the replacement `register` and `register_with_interest` APIs are unsafe and require the caller to keep the file descriptor valid, open and bound to the same underlying file description for the full `AsyncFd` lifetime. This closes the safe-API I/O-safety gap described by [RUSTSEC-2026-0386](https://rustsec.org/advisories/RUSTSEC-2026-0386).

Tokio 1.53.4 stays on the 1.53 LTS branch (rather than moving this update to the 1.54 line). Its dependency requirements are met by the existing locked mio/socket2/tokio-macros versions. A repository code-search review found no Xenia call sites using `AsyncFd::new` or `AsyncFd::with_interest`; the CI build and cross-platform tests remain the authoritative compile/runtime check.

## Residual qualification

1. This local review does not establish that every remote endpoint has migrated away from removed trust anchors. Run the normal TLS handshake/interoperability tests on each supported transport and platform.
2. Do not treat transport success as proof of certificate-path validation by a remote peer; each connection validates the chain in its own TLS stack.
3. Re-run `cargo deny check advisories bans licenses sources`, `cargo vet --locked`, the Rust 1.94 MSRV build, feature builds and platform CI on the exact PR head.
4. Keep this exemption version-specific. Any future root-bundle, verifier or Tokio update requires a new delta review or accepted upstream cargo-vet audit.

## Primary upstream references

- [rustls-webpki 0.103.16 release / SPKI distrust change](https://github.com/rustls/webpki/releases/tag/0.103.16)
- [webpki-roots/root-certs 1.0.10 root removal](https://github.com/rustls/webpki-roots/pull/133)
- [webpki-roots 1.0.11 additional CA removals](https://github.com/rustls/webpki-roots/pull/136)
- [webpki-roots/root-certs 1.0.12 trust-anchor updates](https://github.com/rustls/webpki-roots/pull/139)
- [Tokio 1.53.3 release notes](https://github.com/tokio-rs/tokio/releases/tag/tokio-1.53.3)
- [Tokio 1.53 LTS release line](https://github.com/tokio-rs/tokio/releases)
