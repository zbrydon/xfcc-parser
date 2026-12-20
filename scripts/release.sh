#!/usr/bin/env bash
# Creates the GitHub release and tag for a version once it is approved on npm.
# Usage: scripts/release.sh [version], defaulting to the version on origin/main.
# A `v*` tag cannot be removed, so any failure stops before `gh`.
set -euo pipefail

cd "$(dirname "$0")/.."

git fetch --quiet origin main
version="${1:-$(git show origin/main:package.json | node -p 'JSON.parse(require("fs").readFileSync(0)).version')}"

# Exit 2 means no such tag. 0 means it exists, anything else is a failed check.
status=0
git ls-remote --exit-code origin "refs/tags/v$version" > /dev/null || status=$?
if [ "$status" -ne 2 ]; then
  echo "v$version already exists, or the check failed (exit $status)" >&2
  exit 1
fi

# The commit the published package was built from, per its SLSA provenance:
# main may have moved on since. `gh` checks the signature, that it covers this
# tarball, and the signing workflow. The commit comes from the certificate,
# which GitHub's OIDC token fills in, not the predicate, which the workflow writes.
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
url="$(pnpm view "xfcc-parser@$version" dist.attestations.url)"
: "${url:?no provenance for xfcc-parser@$version}"
curl -fsS "$url" | node -e '
const { attestations } = JSON.parse(require("fs").readFileSync(0));
console.log(JSON.stringify(attestations.find((a) => a.predicateType === "https://slsa.dev/provenance/v1").bundle));
' > "$tmp/bundle.json"
curl -fsS "$(pnpm view "xfcc-parser@$version" dist.tarball)" -o "$tmp/package.tgz"
sha="$(gh attestation verify "$tmp/package.tgz" --bundle "$tmp/bundle.json" \
  --digest-alg sha512 --repo zbrydon/xfcc-parser --source-ref refs/heads/main \
  --signer-workflow zbrydon/xfcc-parser/.github/workflows/release.yml \
  --format json --jq '.[0].verificationResult.signature.certificate.sourceRepositoryDigest')"
[[ "$sha" =~ ^[0-9a-f]{40}$ ]] || { echo "no commit in the provenance" >&2; exit 1; }
git merge-base --is-ancestor "$sha" origin/main || { echo "$sha is not on main" >&2; exit 1; }

# awk reads all its input: exiting early kills `git show` with SIGPIPE on a large
# file, which pipefail turns into a silent abort.
notes="$(git show "$sha:CHANGELOG.md" | awk -v v="$version" '/^## /{f=$2==v;next}f')"
: "${notes:?no CHANGELOG.md section for $version}"

gh release create "v$version" --target "$sha" --title "v$version" --notes "$notes"
