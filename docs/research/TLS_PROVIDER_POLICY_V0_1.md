# Xenia TLS provider policy and WebPKI qualification v0.1

## Decision

The peer app and Iroh transport use one explicit Rustls Ring provider rather than allowing Reqwest defaults to silently enable AWS-LC alongside Iroh's Ring configuration.

The peer app now uses:
- Reqwest with default features disabled, retaining JSON, charset, HTTP/2 and system-proxy behavior, and enabling rustls-no-provider.
- A direct Rustls dependency with default features disabled and the ring feature enabled.
- Process startup initialization of the Ring CryptoProvider before any HTTP or QUIC client is constructed.
- The real HTTP operator-auth smoke test initializes and asserts provider availability before reqwest::Client::new.

Iroh 1.0.2 already uses Reqwest's rustls-no-provider feature and selects Ring through its tls-ring feature across QUIC, relay and DNS paths. The app configuration is aligned with that explicit design.

Cargo.lock retains optional aws-lc-rs/aws-lc-sys dependency entries because upstream Rustls/WebPKI manifests declare those optional dependencies; Cargo's lock format resolves them even when their features are not enabled. The selected Xenia feature graph is Ring-only: Reqwest uses rustls-no-provider, Rustls selects ring, and no AWS-LC feature is enabled. Exact-version cargo-vet exemptions are scoped to these lock-only optional packages and must be revisited if the feature graph changes.

This is not a claim that Ring is universally safer or faster than AWS-LC. It is a consistency decision for this graph: no implicit provider selection, no duplicate provider build through Reqwest defaults, and one intentional process-level provider.

## Certificate validation security update

Xenia upgrades rustls-webpki from 0.103.13 to 0.103.17. RustSec RUSTSEC-2026-0382 / CVE-2026-111943 describes certificate path validation accepting distrusted emSign intermediate public keys under some configured trust-anchor paths. RustSec lists versions >=0.103.16 and <0.104.0-alpha.1 as patched.

The upstream stable-branch fix is rustls/webpki PR #546, merged in commit e981b775c50fe3d7f7802127164673e8043b0523. It adds eight SPKI encodings to a deny-list and rejects a certification path when a distrusted SPKI appears in the path or trust anchor. Regression tests cover leaf, intermediate and root distrust, cross-signing, unused intermediates, and valid alternate paths.

The local cargo-vet entry is deliberately scoped to 0.103.13 -> 0.103.17 and points to the source review at docs/security/audits/rustls-webpki-0.103.17.md. That is a local maintainer review, not an independent cryptographic audit.

## Industry positioning

| Approach | Strength | Xenia qualification target |
|---|---|---|
| Rustls with default AWS-LC provider | Opinionated default; useful AWS-LC capabilities including FIPS-oriented configurations | Do not inherit a provider implicitly through one HTTP client |
| Rustls with Ring provider | Explicit provider selection; Ring is already selected by Xenia's Iroh path | One provider configured before client creation; record resolved feature graph |
| Rustls no-provider | Lets the application install its own CryptoProvider | Fail startup/tests if provider is absent; do not let client construction panic unexpectedly |
| Platform verifier | Uses platform trust integration for certificate roots | Keep hostname, chain and distrusted-key checks enabled; test platform-specific trust behavior |
| Traditional TLS benchmark suites | Measure handshake throughput/latency and cipher behavior | Add certificate-path security cases and end-to-end QUIC/HTTP client behavior |

Provider performance must be compared on the same hardware, toolchain, Rustls version, ciphersuite policy, root store, session-resumption policy, payload, and concurrency. A Ring-only build and an AWS-LC build are distinct configurations; do not compare them when feature sets or trust stores differ.

## Required tests

1. Build the peer app with its production feature set and prove the selected Rustls feature graph contains Ring and not AWS-LC.
2. Construct a Reqwest client after provider installation in the live operator-auth HTTP smoke.
3. Fail closed when no provider can be installed.
4. Reject each known distrusted SPKI when used as leaf, intermediate or trust anchor.
5. Reject distrusted certificates in cross-signed paths even when issuer names differ.
6. Accept a valid alternate path that avoids a distrusted SPKI.
7. Preserve rejection of hostname mismatch, expiry, invalid EKU, invalid signature, unsupported algorithms and revoked certificates where revocation data is configured.
8. Exercise QUIC and HTTP client startup with the same process-level provider installed.
9. Run on Linux, Windows and macOS; platform root verification remains an OS-specific behavior and needs separate evidence.

## Benchmark programme

See benchmarks/tls-provider-and-webpki-v0.1.json. Status is preregistered_unmeasured. No performance improvement is claimed.

The comparison must report:
- TLS 1.3 full and resumed handshake p50/p95/p99/p99.9 latency.
- QUIC connection setup p50/p95/p99 and time to first authenticated application frame.
- CPU time per handshake and CPU utilization under 1/8/32/128 concurrent sessions.
- Peak and steady-state memory per connection.
- Binary size and cold-start cost of the selected cryptographic provider.
- Verification throughput and certificate-path depth sensitivity.
- All security regression outcomes, with zero acceptance of the eight known distrusted SPKIs.

Correctness and performance are separate gates. A faster handshake cannot compensate for a certificate path accepted contrary to the trust policy. Publish exact commit, build feature graph, hardware, OS, root store, toolchain and raw samples.

## Primary references

- RustSec RUSTSEC-2026-0382: https://rustsec.org/advisories/RUSTSEC-2026-0382
- Upstream rustls/webpki fix: https://github.com/rustls/webpki/pull/546
- Reqwest rustls-no-provider: https://docs.rs/reqwest/latest/reqwest/tls/index.html
- Iroh 1.0.2 feature selection: https://github.com/n0-computer/iroh/blob/v1.0.2/iroh/Cargo.toml
