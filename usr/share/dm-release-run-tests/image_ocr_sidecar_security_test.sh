#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003  ## 3-space indent to match the dm-release-run-tests siblings

## Pins image-ocr-sidecar's hostile-entry handling in the ACCOUNT-OWNED shot dir the sidecar reads
## and writes AS ROOT (dm-release-run / content-gate hand it the whole dir):
##   * FINDING 4 (write LPE) -- a planted '<image>.ocr.txt -> <root-file>' symlink must NOT be
##     followed; root must not clobber the target. RED pre-fix: open(sidecar,"w") follows -> the
##     symlink target is overwritten with the OCR text.
##   * FINDING 5 (read) -- a symlinked '<image>.png' must NOT be followed (no root-file read via the
##     link), and a FIFO '<image>.png' must NOT hang the root reader. RED pre-fix: tesseract opens the
##     path directly, following the symlink and blocking on the FIFO.
##
## Drives the REAL sidecar (NOT the content_gate stub) + the real ocr.py/image_gate.py. Needs
## tesseract + python3-pil (the sandbox has both); unprivileged, reproducing the leak SHAPE.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

test_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
subject=""
for candidate in "${IMAGE_OCR_SIDECAR_BIN:-}" \
   "${test_dir}/../../bin/image-ocr-sidecar" \
   "/usr/bin/image-ocr-sidecar"; do
   [ -n "${candidate}" ] || continue
   if [ -x "${candidate}" ]; then
      subject="$(readlink --canonicalize -- "${candidate}")"
      break
   fi
done
[ -n "${subject}" ] || { printf '%s\n' "FATAL: image-ocr-sidecar not found" >&2; exit 1; }

## style-ok: no-has  ## self-contained suite; a required dep absent is FATAL, not a has()-gated skip
command -v tesseract >/dev/null 2>&1 || { printf '%s\n' "FATAL: tesseract not installed" >&2; exit 1; }

work="$(mktemp --directory --tmpdir ocr-sidecar-sec-test.XXXXXX)"
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup() { safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT

failures=0
check() {
   if [ "$2" = 'true' ]; then
      printf '%s\n' "ok: $1"
   else
      printf '%s\n' "FAIL: $1" >&2
      failures=$((failures + 1))
   fi
}

## A real PNG carrying text, so the REAL file's OCR succeeds (rc 0) and a sidecar is written -- the
## signal that distinguishes "read accepted" from "symlink/FIFO refused (no sidecar)". Embedded as
## base64 (decoded per use) so the suite carries no PIL dependency of its own.
png_b64="${work}/canary-png.b64"
cat > "${png_b64}" <<'B64'
iVBORw0KGgoAAAANSUhEUgAAANwAAABACAIAAAD+nI7uAAAEE0lEQVR4nO3cP0g6fxzH8dN+FLoUUmYUrS2ZYEGYed4ZChE0RNmf
oSBqaWiKXAJpkgjaWiqsrYgIgggRzAqsiGiQMsHRIQqqpSSvus9vOL4iWv78Cd96D6/HdN7nPn86ngguqRhjHAAl6t8+AEAuRAnk
IEogB1ECOYgSyEGUQA6iBHIQJZCDKIEcRAnkIEogB1ECOYgSyEGUQA6iBHIQJZCDKIEcRAnkIEogB1ECOYgSyEGUQA6iBHIQJZCD
KIGcQlFeXV25XC5RFJ1OZzKZ5DiuqqpKGdJqtYIgiKJotVo3NjaybyqWlpY4jltdXTWbzXa7vaenR1lBsba2VlFRcX9/nz3Rbreb
zebj4+PMY0VO12g0oihmRjOH/M+NYrGY0WiUZVkZbWtru76+LvrVwV/DvmcymZLJJGNsZ2fH7XYzxiorK5WhzMXLy4vD4dje3s6+
qQgGg6IoplIpxtjBwYHD4cgM9fb2zszM+P3+nNWi0ajRaCxhemdnZzgczlmtmI2GhoY2NzcZY/v7+8rfCL+uUJR1dXWJRIIxJknS
yckJ+ypKxtjl5aXVamV5UbpcrrOzs8zHyclJSZIYY6+vr11dXfF4vK+vL2c1WZZ1Ol0J00OhEM/zOasVs1EsFmtubv78/LRarTc3
NwXeBvyYQlGur68bDIbx8fHDw0PlzpdRSpJUW1vL8qKsr69/e3vLX3Z3d3dxcZExZjab0+l09sRAINDf31/adJ7nlXNmVityo5GR
kYmJieHh4QKvAn5SoSgZY09PT36/v6Wlxev1sm+iTKVSDQ0NjDGNRmP/4/T01GAwfFnV2NiYyWRqb283GAzBYDAzsaOjQ6fT3d3d
KY8VP105TDgcttls2WcrcqN4PK5Wq+PxeBGvC37Ct1E+PDxEIpHMdc53YXaUR0dH3d3dLO+bkuf58/Nz5VqW5dHRUcbYx8eHxWJR
bgYCgenp6eyJCwsLPp+v5OmCIIRCIeVj8Rvlnxx+17e/vlUqldvtVn7zPj4+NjY2fvnY8/Ozx+OZnZ3NH5qampqbm0un0xzHbW1t
KReRSMRkMikP2Gy2YDCYPcXpdF5cXJQ8fX5+3uv1KtfFbwTU/PPdQHV19crKysDAgEajKSsr8/v92aOSJAmCoFKp3t/fPR6PIAiZ
m8oDFovF5/MlEonW1taamhq9Xr+8vMxx3N7ensPhUJ7RarV6vf729jazbFNTUzQalWVZrVYPDg7+3+k8z5eXlyv5Fr9RiW8O/hoV
w3/yBWLwPQHkIEogB1ECOYgSyEGUQA6iBHIQJZCDKIEcRAnkIEogB1ECOYgSyEGUQA6iBHIQJZCDKIEcRAnkIEogB1ECOYgSyEGU
QA6iBHIQJZCDKIEcRAnkIEogB1ECOYgSyEGUQM6/ZQ02yzLQAAQAAAAASUVORK5CYII=
B64
make_png() { base64 --decode -- "${png_b64}" > "$1"; }

## --- FINDING 4: a symlinked sidecar target is NOT followed on write ---
d1="${work}/d1"
mkdir --parents -- "${d1}"
make_png "${d1}/shot.png"
target="${work}/root-owned-secret"
printf '%s\n' 'SIDECAR_WRITE_SENTINEL_DO_NOT_CLOBBER' > "${target}"
ln --symbolic -- "${target}" "${d1}/shot.png.ocr.txt"
"${subject}" -- "${d1}" >/dev/null 2>&1 || true
got_target="$(cat -- "${target}" 2>/dev/null || true)"
check "a symlinked '<image>.ocr.txt' is not followed; the target is NOT clobbered by root" \
   "$([ "${got_target}" = 'SIDECAR_WRITE_SENTINEL_DO_NOT_CLOBBER' ] && printf '%s' true || printf '%s' false)"

## --- FINDING 5a: a symlinked image input is NOT followed on read ---
d2="${work}/d2"
mkdir --parents -- "${d2}"
make_png "${d2}/target.png"
ln --symbolic -- "${d2}/target.png" "${d2}/badlink.png"
"${subject}" -- "${d2}" >/dev/null 2>&1 || true
check "a symlinked image input is refused (no sidecar written for it)" \
   "$([ ! -e "${d2}/badlink.png.ocr.txt" ] && printf '%s' true || printf '%s' false)"
check "a regular image input beside it is still OCR'd (the guard does not break the real path)" \
   "$([ -e "${d2}/target.png.ocr.txt" ] && printf '%s' true || printf '%s' false)"

## --- FINDING 5b: a FIFO image input does NOT hang the root reader ---
d3="${work}/d3"
mkdir --parents -- "${d3}"
mkfifo -- "${d3}/pipe.png"
start="$(date +%s)"
timeout --kill-after=5 40 "${subject}" -- "${d3}" >/dev/null 2>&1 || true
elapsed=$(( $(date +%s) - start ))
check "a FIFO image input does not hang root (completed in ${elapsed}s, not the 40s outer bound)" \
   "$([ "${elapsed}" -lt 25 ] && printf '%s' true || printf '%s' false)"

if [ "${failures}" -ne 0 ]; then
   printf '%s\n' "${failures} image-ocr-sidecar-security assertion(s) failed" >&2
   exit 1
fi
printf '%s\n' "$(basename -- "$0"): all image-ocr-sidecar-security assertions passed"
exit 0
