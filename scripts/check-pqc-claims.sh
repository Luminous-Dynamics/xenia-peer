#!/usr/bin/env bash
set -euo pipefail

root="${1:-.}"
cd "$root"

# Ban overbroad claims outside documents that explicitly define the migration
# target. The native peer handshake now requires ML-KEM-768 plus BOTH Ed25519
# and ML-DSA-65 transcript signatures. It is hybrid PQ/T, not pure PQ identity:
# Ed25519 remains mandatory, and this script does not certify any deployment.
patterns=(
  "entirely PQC"
  "entirely post-quantum"
  "fully PQC"
  "full PQC"
  "full post-quantum"
  "fully post-quantum"
  "PQC at every layer"
  "PQC-by-default at every layer"
  "quantum-safe remote"
  "quantum-secure remote"
  "quantum-safe evidence"
  "quantum-secure evidence"
)

allow_re='(^|/)(docs/crypto/FULL_PQC_MIGRATION_PLAN\.md|docs/crypto/EVIDENCE_CRYPTO_PROFILE\.md|docs/crypto/FULL_PQC_RUNTIME_REFUSAL_GATE\.md|scripts/check-pqc-claims\.sh|scripts/check-pqc-claim-guard-negative\.sh|scripts/check-evidence-crypto-profile\.sh|scripts/check-full-pqc-runtime-refusal\.sh)$'
failures=0

for pattern in "${patterns[@]}"; do
  while IFS=: read -r file line text; do
    [[ -z "${file:-}" ]] && continue
    if [[ "$file" =~ $allow_re ]]; then
      continue
    fi
    printf 'PQC claim overreach: %s:%s: %s\n' "$file" "$line" "$text" >&2
    failures=$((failures + 1))
  done < <(grep -RIni --exclude-dir=.git --exclude-dir=target --exclude='*.patch' -- "$pattern" . || true)
done

if (( failures > 0 )); then
  cat >&2 <<'MSG'

Strong PQC wording found outside the migration plan.
Use precise wording instead: "The current native peer handshake requires
ML-KEM-768 and both Ed25519 + ML-DSA-65 transcript signatures (hybrid PQ/T).
Pure-PQ identity without Ed25519 is not implemented."
MSG
  exit 1
fi

printf 'PQC claim check passed\n'
