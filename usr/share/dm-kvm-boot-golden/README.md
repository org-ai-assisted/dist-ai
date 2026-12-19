# dm-kvm-boot content goldens

Per-stage **expected-text goldens** for the native-KVM release-image boot lane
(`dm-release-run` -> `rt_lane_kvm_boot` -> `kvm-boot-ocr`). Same model + token engine as
`dm-calamares-install-golden` (the VBox lane) -- one `<stage>.tokens` per frame, phrases matched
case-insensitively with whitespace normalized by `image-text-assert --spec`, so OCR glyph/spacing
noise and minor UI drift do not matter, but a WRONG frame (expected words absent) fails the cell.
Token goldens are resolution-independent, so ONE golden covers both firmware legs (BIOS ~1280x800
and EFI ~1920x1080) -- no per-firmware files.

## Verdict policy (graduated -- identical to the VBox lane)

- A stage WITH a golden here whose shot's OCR is **missing** an expected token -> the cell FAILS.
- A stage with **no** golden here is **UNVALIDATED**: reported in the `.status` sidecar, never
  counted as a validated pass, but it does not fail the cell -- so coverage grows without breaking
  every run on day one.
- Structural gates stay separate + always on in `rt_publish_result`: `image-blank-check` (blank /
  near-black frames) and `image-dup-check` (a stuck capture repeated across milestones).

## Stage labels (what `content_gate_run` looks up)

`content_gate_run` maps each `NN-<stage>.png` shot to `<stage>.tokens` (it strips the leading
`NN-` ordering prefix). The KVM lane produces:

- Milestone frames (already regex-gated by `kvm-boot-ocr --expect`, so content goldens here are a
  supplementary cross-check): `desktop`, `login`, `gateway-login` (and, for a Whonix pair,
  `workstation-*`).
- Battery frames (prefix `2N-`, so they sort after milestones): the lane snaps a DIAGNOSTIC frame
  ONLY for `check10` and for any FAILED check -- not for every passing check (identical
  PASS-mark frames would trip `image-dup-check` and carry no evidence the PASS line does not). The
  frame renders that check's own captured output on screen, so `check10`'s frame carries the
  `is-system-running:` state line + the `systemctl --failed` dump naming the culprit. For a Whonix
  pair each domain's frames are role-prefixed (`2N-gateway-check10.png` -> `gateway-check10.tokens`,
  `2N-workstation-check10.png` -> `workstation-check10.tokens`) so the two domains do not collide in
  the shared cell dir.

## Approving / adding a golden (seed from a HEALTHY run)

1. Pull the stage's shot from a known-good run and read its OCR: `image-ocr-sidecar <shot>` writes
   `<shot>.ocr.txt` (the lane also writes `<shot>.ocr.txt` sidecars automatically).
2. Pick 1-3 DISTINCTIVE phrases the stage's frame reliably shows across BOTH firmwares.
3. Write them to `<stage>.tokens` (one per line; `#` starts a comment). A clean, stable phrase
   beats a long exact transcript.
4. Commit it -- the commit IS the approval.

## Current state

Seeded from the live OVH frozen-release run during validation (see the plan's OVH step). Until a
stage is seeded it is UNVALIDATED by the graduated policy above -- the content-gate is WIRED and
enforces every seeded golden; it never false-fails an unseeded stage.
