#!/usr/bin/env bash
# Publish exiffence 0.1.0 to github.com/davidpluharik-wq/exiffence.
#
# Run this once, from your own terminal, where you are authenticated to GitHub
# with an account that can write to davidpluharik-wq:
#
#     cd ~/Desktop/GitHub-Factory/projects/exiffence
#     ./publish.sh
#
# It is safe to run twice: each step checks whether it already happened. It
# never force-pushes and never touches any other repository.

set -euo pipefail

cd "$(dirname "$0")"

REPO="davidpluharik-wq/exiffence"
DESCRIPTION="Inspect and strip EXIF, GPS, XMP and PNG metadata offline without re-encoding."
TOPICS='{"names":["exif","privacy","metadata","jpeg","png","security","cli","offline"]}'
TAG="v0.1.0"

say() { printf '\n\033[1m%s\033[0m\n' "$*"; }
ok()  { printf '  ok  %s\n' "$*"; }
skip() { printf '  --  %s\n' "$*"; }

say "Checking local repository"
if [ "$(git branch --show-current)" != "main" ] || [ -n "$(git status --porcelain)" ]; then
  echo "  Publish requires main with all changes committed." >&2
  exit 1
fi
EXPECTED_REMOTE="https://github.com/$REPO.git"
if [ "$(git remote get-url --push origin)" != "$EXPECTED_REMOTE" ]; then
  echo "  Expected origin push URL: $EXPECTED_REMOTE" >&2
  exit 1
fi
if git rev-parse -q --verify "refs/tags/$TAG" >/dev/null; then
  if [ "$(git rev-parse "$TAG^{commit}")" != "$(git rev-parse HEAD)" ]; then
    echo "  $TAG points to a different commit; review the release version before publishing." >&2
    exit 1
  fi
fi

say "Checking authentication"
LOGIN=$(gh api user --jq .login)
if [ "$LOGIN" != "davidpluharik-wq" ]; then
  echo "  Logged in as $LOGIN, expected davidpluharik-wq." >&2
  echo "  Run: gh auth login -h github.com" >&2
  exit 1
fi
ok "authenticated as $LOGIN"

say "Checking the repository exists"
if gh repo view "$REPO" >/dev/null 2>&1; then
  ok "repository exists"
else
  gh repo create "$REPO" --public --description "$DESCRIPTION"
  ok "created public repository $REPO"
fi

say "Pushing main"
git push -u origin main
ok "main pushed"

say "Setting repository metadata"
gh api -X PATCH "repos/$REPO" -f description="$DESCRIPTION" >/dev/null
ok "description set"
gh api -X PUT "repos/$REPO/topics" --input - <<<"$TOPICS" >/dev/null
ok "8 topics set"

say "Tagging $TAG"
if git rev-parse -q --verify "refs/tags/$TAG" >/dev/null; then
  skip "tag $TAG already exists locally"
else
  git tag -a "$TAG" -m "exiffence 0.1.0"
  ok "tagged $TAG"
fi
git push origin "$TAG"
ok "tag pushed"

say "Creating the release"
if gh release view "$TAG" -R "$REPO" >/dev/null 2>&1; then
  skip "release $TAG already exists"
else
  gh release create "$TAG" --verify-tag -R "$REPO" --title "exiffence 0.1.0" --notes-file - <<'NOTES'
First release. Offline metadata inspector and stripper for JPEG and PNG files: see what
a photo or screenshot would reveal before sharing it, then write a cleaned copy without
decoding or re-encoding the image.

### What it does

- `inspect FILE...` reports decoded metadata fields, sensitive findings, informational
  notes and a verdict, with exit 0 when clean, 1 on sensitive findings (override with
  `--fail-on never`) and 2 on any error. `--json` emits stable machine-readable output;
  text output uses color on a terminal and `--no-color` disables it.
- `strip FILE... (--out DIR | --in-place) [--force]` removes metadata containers:
  JPEG APP1 (Exif/XMP), APP13 (Photoshop IRB/IPTC), COM and other non-JFIF/ICC APPn
  segments, and PNG `tEXt`, `zTXt`, `iTXt`, `eXIf` and `tIME` chunks. JPEG scan data and
  PNG `IDAT` chunks are preserved byte-for-byte, as are APP0 JFIF/JFXX and APP2 ICC
  profiles.
- EXIF supports both byte orders and IFD0, Exif and GPS sub-IFDs, signed and unsigned
  rationals, GPS DMS to decimal with south/west negative, and altitude reference, with
  bounded loops and sizes so malformed metadata becomes a warning instead of a crash.
- File validation: JPEG SOI and segment framing, PNG signature, chunk CRCs and required
  IHDR/IDAT/IEND chunks. Corrupt files are refused by both commands.
- Overwrite safety: `--out` refuses to write over an input, including through hard links
  or symlinks and even with `--force`; writes go through a synced temporary file and
  atomic replace, keeping permissions. `--in-place` leaves clean files untouched.

### Demo

`tools/make_demo.py --check` reproduces the two deterministic 1x1 files in `examples/`:
`photo.jpg` (1697 bytes with 24 metadata fields and 20 sensitive findings) strips to
347 bytes, and `diagram.png` (342 bytes) strips to 90 bytes. Tests build their own JPEG
and PNG fixtures in memory, with no third-party runtime dependencies.

Python 3.9+. MIT licensed. CI runs on Python 3.9, 3.11, 3.13 and 3.14.
NOTES
  ok "release published"
fi

say "Done"
printf '  repo     https://github.com/%s\n' "$REPO"
printf '  release  https://github.com/%s/releases/tag/%s\n' "$REPO" "$TAG"
printf '  actions  https://github.com/%s/actions\n' "$REPO"
cat <<'NEXT'

Next: wait for CI to finish on Python 3.9, 3.11, 3.13 and 3.14. Once it is green,
add this line under the first heading in README.md and commit:

  [![CI](https://github.com/davidpluharik-wq/exiffence/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/davidpluharik-wq/exiffence/actions/workflows/ci.yml)

Only add the badge if the run passed; a red badge is worse than no badge.
NEXT
