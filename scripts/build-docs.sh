#!/usr/bin/env bash
# Build docs.nazelo.dev — the whole naZelo family, from two repositories.
#
# naZelo Trust is a separate package in a separate repository, and it has no
# domain of its own: the family shares one brand and one domain, so its
# documentation belongs on this site. Rather than a plugin that clones over the
# network mid-build, the sibling's `docs/` is copied in here, before mkdocs runs.
#
# `docs/trust/` is therefore GENERATED and gitignored. Editing a file in it edits
# a copy that the next build overwrites — change it in the nazelo-trust
# repository instead.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$here"

# Where the sibling is: the CI layout (actions/checkout refuses a path outside
# the workspace, so it lands inside this one), a side-by-side checkout, or a
# nested layout a developer may have.
trust=""
for candidate in "_sibling/nazelo-trust" "../nazelo-trust" "../../_NAZELO/nazelo-trust"; do
  if [ -d "$candidate/docs" ]; then trust="$candidate"; break; fi
done

if [ -z "$trust" ]; then
  echo "error: nazelo-trust not found beside this repository." >&2
  echo "       This site publishes the whole family, so the build needs it:" >&2
  echo "         git clone https://github.com/kionowo/nazelo-trust ../nazelo-trust" >&2
  exit 1
fi

echo "trust docs from: $(cd "$trust" && pwd)"
rm -rf docs/trust
mkdir -p docs/trust
cp "$trust"/docs/*.md docs/trust/

# The sibling's docs-internal/ must not travel: it is outside its docs_dir for
# the same reason it is outside ours.
if [ -e docs/trust/docs-internal ]; then
  echo "error: docs-internal reached the copy" >&2
  exit 1
fi

exec mkdocs build --strict -d "$here/site" "$@"
