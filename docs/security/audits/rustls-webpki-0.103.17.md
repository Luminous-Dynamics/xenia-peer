# Local source review: rustls-webpki 0.103.13 -> 0.103.17

**Disposition:** local, version-specific cargo-vet review for safe-to-deploy in Xenia's Ring-only Rustls configuration. This is not an independent third-party audit and does not certify the complete WebPKI implementation.

## Security reason for the update

RustSec RUSTSEC-2026-0382 / CVE-2026-111943 describes certificate-path validation accepting paths containing distrusted emSign intermediate public keys when the configured trust anchors permit those paths. The advisory lists rustls-webpki versions >=0.103.16 and <0.104.0-alpha.1 as patched. Xenia pins 0.103.17, inside that patched range.

Advisory: https://rustsec.org/advisories/RUSTSEC-2026-0382

## Reviewed upstream change

The upstream stable-branch patch is rustls/webpki PR #546, merged 2026-10-20:

- PR: https://github.com/rustls/webpki/pull/546
- Merge commit: e981b775c50fe3d7f7802127164673e8043b0523
- Commit signature: GitHub reports the commit's GPG signature as verified.

The security-relevant source changes in that patch:

1. Adds an explicit CertDistrusted verification error.
2. Adds the SPKI deny-list for eight emSign intermediate key encodings.
3. Checks the current path certificate's subject-public-key-info before accepting a path node.
4. Checks trust-anchor subject-public-key-info before accepting a trust anchor.
5. Adds regression tests for distrust of a leaf, intermediate and root; cross-signing; unused unrelated intermediates; and a valid alternate path.

The patch rejects paths containing the known distrusted public keys rather than relying on the certificate's issuer name or chain position. This is important because the same key can be cross-signed under different issuer chains.

The 0.103.17 version is within RustSec's patched range. Its crate checksum is pinned in Xenia's Cargo.lock. This local review is scoped to the security-relevant upstream patch and the package version's placement in the published fixed range; it is not a substitute for auditing every cryptographic algorithm or all source changes in the crate.

## Xenia configuration review

- rustls-webpki remains at 0.103.17; Xenia does not downgrade below the patched range.
- The peer app selects reqwest's rustls-no-provider feature and explicitly enables Ring through rustls with default features disabled.
- Xenia installs the Ring provider before constructing the live HTTP client. Iroh already selects Ring for its QUIC/DNS/relay TLS paths.
- Cargo.lock retains optional AWS-LC dependency entries required by upstream manifests, but the active Xenia feature graph does not enable the AWS-LC provider; Ring is the selected provider. No TLS verification, certificate validation, root-store or hostname-verification checks are disabled.
- The existing safe-to-deploy exemption for 0.103.13 is retained only as the prior version's baseline for this delta review.

## Validation still required

This review does not prove runtime correctness. Exact-head CI must demonstrate:

- the lockfile resolves with one provider configuration;
- the peer and viewer feature builds compile;
- the live operator-auth HTTP smoke test completes with Ring installed;
- QUIC smoke tests still pass;
- cargo-deny and cargo-vet accept the updated graph.

A separate end-to-end certificate suite should include the distrusted emSign SPKIs, alternate cross-signed paths, unrelated intermediates, expired certificates, hostname mismatch, and custom-root behavior. No benchmark or runtime test result is claimed by this document.
