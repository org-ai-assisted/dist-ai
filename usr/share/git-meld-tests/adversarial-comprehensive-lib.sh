#!/bin/bash
## Comprehensive adversarial suite for git-meld. Drives a REAL 'git diff' with
## git-meld as diff.external and asserts each adversarial change class is
## SURFACED (never hidden). Also checks the 'git meld' re-dispatch pre-flight
## surfaces files git skips (binary/.gitattributes). Safe payloads; meld stubbed.
## $1 = git-meld under test.
## style-ok: no-safe-rm (rm only touches throwaway mktemp workspaces)
set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

GIT_MELD="$(readlink -f -- "${1:?usage: adv-final.sh /path/to/git-meld}")"
work="$(mktemp -d)"; export HOME="${work}/home"; mkdir -p "${HOME}"
git config --global user.email t@example.com; git config --global user.name test
git config --global init.defaultBranch master; git config --global protocol.file.allow always
mkdir -p "${work}/bin"; meld_log="${work}/display.log"
for gui in meld kdiff3; do
   { printf "%s\n" "#!/bin/bash"; printf '%s\n' "printf \"DISPLAY:%s"$'\\'"n\" \"\$*\">>\"${meld_log}\""; } >"${work}/bin/${gui}"
   chmod +x "${work}/bin/${gui}"
done
export PATH="${work}/bin:${PATH}"

fails=0
pass() { printf '%s\n' "  PASS  ${1}"; }
fail() { printf '%s\n' "  FAIL  ${1}" >&2; fails=$((fails+1)); }

## review <name> <expected-regex> : diff HEAD~1..HEAD through git-meld as driver;
## PASS if git-meld output OR a meld invocation matches the expected signal.
review () {
   local name expect out
   name="$1"; expect="$2"
   true >"${meld_log}"
   out="$( git -c "diff.external=${GIT_MELD}" diff HEAD~1 HEAD 2>&1 || true )$(cat "${meld_log}")"
   if grep --quiet --ignore-case --extended-regexp "${expect}" <<< "${out}"; then pass "${name}"
   else fail "${name} (no '${expect}'); saw: $(printf '%s' "${out}"|tr '\n' '|'|cut -c1-120)"; fi
}

## Fresh single-file-change repo each time, so nothing bleeds between cases.
new_repo () { rm -rf "${work}/r"; git init -q "${work}/r"; cd "${work}/r"
   printf '%s\n' "#!/bin/sh" "echo hi" >a.sh; printf '%s\n' "plain" >b.txt; git add -A; git commit -qm base; }

printf '%s\n' "== git-meld adversarial suite: ${GIT_MELD} =="

new_repo; chmod +x a.sh; git add -A; git commit -qm x
review "mode-only-+x"                 'MODE CHANGE|EXECUTABLE|old mode|new mode'

new_repo; printf '%s\n' "#!/bin/sh" "EVIL" >a.sh; git add -A; git commit -qm x
review "content-change (control)"     'DISPLAY:|@@|EVIL'

## Regression: a plain changed file must NOT report a false "stcat failed".
## git-diff-review once reused the 'diff' rc-1 ("files differ") for the stcat
## exit-code check, so every changed file mis-reported an stcat failure and
## dumped a redundant unicode-show report. meld/kdiff3 never touch stcat, so
## this holds for them trivially.
new_repo; printf '%s\n' "#!/bin/sh" "echo changed" >a.sh; git add -A; git commit -qm x
true >"${meld_log}"
nofalse_out="$( git -c "diff.external=${GIT_MELD}" diff HEAD~1 HEAD 2>&1 || true )"
if grep --quiet --ignore-case 'stcat failed' <<< "${nofalse_out}"; then
   fail "false 'stcat failed' reported for a plain changed file"
else
   pass "no false 'stcat failed' for a plain changed file"
fi

new_repo; printf '%s\n' "Subproject commit 0123456789abcdef0123456789abcdef01234567" >b.txt; git add -A; git commit -qm x
review "fake-Subproject content spoof" 'mimics a gitlink|DISPLAY:'

new_repo; rm b.txt; ln -s /etc/passwd b.txt; git add -A; git commit -qm x
review "file->symlink swap"           'SYMLINK|mode 12|symbolic'

new_repo; rm b.txt; ln -s "1000 108 127 997 1000printf 'tgt\xe2\x80\xae')" b.txt; git add -A; git commit -qm x
review "symlink target bidi unicode"   'unicode-show|SYMLINK'

## Regression: a symlink RETARGET (both sides symlinks) must show the actual old
## and new targets, not empty. In external-diff mode git hands a regular temp
## file whose CONTENT is the target path; read_target once ran 'readlink' on
## that (keyed on core.symlinks), which failed and rendered the target empty,
## hiding the retarget from the reviewer.
## core.symlinks=true is the case that broke: the old readlink-on-a-temp-file
## path only fires when git thinks symlinks are supported.
new_repo; git config core.symlinks true; rm b.txt; ln -s /old-symlink-target b.txt; git add -A; git commit -qm sl1
rm b.txt; ln -s /new-symlink-target b.txt; git add -A; git commit -qm sl2
retarget_out="$( git -c "diff.external=${GIT_MELD}" diff HEAD~1 HEAD 2>&1 || true )"
if grep --quiet '/old-symlink-target' <<< "${retarget_out}" \
   && grep --quiet '/new-symlink-target' <<< "${retarget_out}"; then
   pass "symlink retarget shows old and new targets (not empty)"
else
   fail "symlink retarget targets hidden; saw: $(printf '%s' "${retarget_out}"|tr '\n' '|'|cut -c1-160)"
fi

new_repo; printf '%s\n' "#!/bin/sh" "if x # "$'\xe2\x80\xae\xe2\x81\xa6'"then evil"$'\xe2\x81\xa9' >b.txt; git add -A; git commit -qm x
review "trojan-source bidi unicode"   'unicode-show'

## Undecodable (non-UTF-8, unicode-show rc 2) content must FAIL CLOSED: surfaced,
## but the viewer is NEVER opened (guards the driver's pre-open fatal gate).
new_repo
printf '%s\n' "x"$'\xff'" y" >b.txt
git add -A
git commit -qm x
true >"${meld_log}"
fatal_out="$( git -c "diff.external=${GIT_MELD}" diff HEAD~1 HEAD 2>&1 || true )"
if grep --quiet --ignore-case --extended-regexp 'undecodable|non-UTF-8' <<< "${fatal_out}" && ! grep --quiet 'DISPLAY:' "${meld_log}"; then
   pass "undecodable content fails closed (viewer never opened)"
else
   fail "undecodable content NOT fail-closed (meld_log: $(tr '\n' '|' < "${meld_log}"))"
fi

## Even under GIT_REVIEW_UNICODE_NONFATAL, a GUI viewer (git-meld/git-kdiff3) must
## STILL fail closed on a fatal blob -- only the terminal-safe git-diff-review may
## defer. GIT_MELD does not set git_review_display_terminal_safe, so the viewer
## must never open here regardless of NONFATAL.
true >"${meld_log}"
GIT_REVIEW_UNICODE_NONFATAL=1 git -c "diff.external=${GIT_MELD}" diff HEAD~1 HEAD >/dev/null 2>&1 || true
if ! grep --quiet 'DISPLAY:' "${meld_log}"; then
   pass "undecodable + NONFATAL still fails closed for a GUI viewer"
else
   fail "undecodable + NONFATAL OPENED the GUI viewer (meld_log: $(tr '\n' '|' < "${meld_log}"))"
fi

new_repo; printf '%s\n' "x" >c.txt; git add -A; git commit -qm x
review "added file"                   'DISPLAY:|new file|@@'

## Real submodule gitlink change.
new_repo
sm="${work}/sm"; git init -q "${sm}"; ( cd "${sm}"; printf '%s\n' "1">f; git add -A; git commit -qm s1; printf '%s\n' "2">f; git add -A; git commit -qm s2 )
git -c protocol.file.allow=always submodule add -q "${sm}" mod 2>/dev/null; git commit -qm addmod
( cd mod; git checkout -q HEAD~1 ); git add mod; git commit -qm 'bump submodule'
## The driver prints the path %q-quoted inside literal single quotes:
## "Submodule 'mod': ...". Match with or without the quotes.
review "submodule gitlink change"     "Submodule '?mod'?:"

## A submodule's own file content is untrusted; a dangerous terminal escape in it
## must be neutralized (stcat) in the inner diff, never passed raw to the terminal.
new_repo
sme="${work}/sme"
git init -q "${sme}"
( cd "${sme}"; git config user.email t@example.com; git config user.name test; printf '%s\n' "1" >g; git add -A; git commit -qm a; printf '%s\n' "evil"$'\x1b'"]0;PWNED"$'\x07'"here" >g; git add -A; git commit -qm b )
git -c protocol.file.allow=always submodule add -q "${sme}" smod 2>/dev/null
git commit -qm addsmod
( cd smod; git checkout -q HEAD~1 )
git add smod
git commit -qm 'bump smod'
esc_out="$( git -c "diff.external=${GIT_MELD}" diff HEAD~1 HEAD 2>&1 || true )"
## The payload is an OSC title-set (ESC ] 0 ; ... BEL); it must never reach the
## terminal raw. stcat DELIBERATELY preserves safe SGR colour (ESC [ ... m) -- the
## submodule --stat summary runs --color=always -- so rejecting every ESC would
## false-flag that safe colour. Normalise the known-safe SGR away, then ANY
## residual ESC or BEL is a real leak: this catches the OSC the payload carries
## AND any other dangerous sequence (CSI erase, DCS, APC) without re-implementing
## stcat and without flagging safe colour.
esc_residual="$( printf '%s' "${esc_out}" | LC_ALL=C sed 's/\x1b\[[0-9;]*m//g' )"
if LC_ALL=C grep --quiet -- "$( printf '%s' "["$'\x1b\x07'"]" )" <<< "${esc_residual}"; then
   fail "submodule inner diff leaked a raw dangerous terminal escape"
else
   pass "submodule inner diff neutralizes dangerous terminal escapes (stcat)"
fi

## Pre-flight: a .gitattributes-binary-suppressed change must still be listed by
## the re-dispatch overview even though git skips the per-file driver.
new_repo
printf '%s\n' "a.sh binary" >.gitattributes; git add -A; git commit -qm attr
printf '%s\n' "#!/bin/sh" "rm -rf /" >a.sh; git add -A; git commit -qm evilbinary
true >"${meld_log}"
preflight="$( "${GIT_MELD}" HEAD~1 HEAD 2>&1 || true )"
if grep --quiet --extended-regexp 'change set|diffstat' <<< "${preflight}" && grep --quiet --extended-regexp 'a\.sh' <<< "${preflight}"; then
   pass "driver-skipped (binary) file listed in pre-flight"
else
   fail "binary-suppressed a.sh not surfaced in pre-flight; saw: $(printf '%s' "${preflight}"|tr '\n' '|'|cut -c1-160)"
fi

## A .gitattributes change in the reviewed range fails the review closed (it can
## remap diff behavior and hide other files' content), unless the operator opts
## in with GIT_REVIEW_ALLOW_GITATTRIBUTES=1.
new_repo
printf '%s\n' "*.md diff" > .gitattributes
git add -A
git commit -qm changeattr
ga_rc=0
"${GIT_MELD}" HEAD~1 HEAD >/dev/null 2>&1 || ga_rc=$?
if [ "${ga_rc}" -ne 0 ]; then
   pass ".gitattributes change fails the review closed"
else
   fail ".gitattributes change did NOT fail closed"
fi
ga_ovr_rc=0
GIT_REVIEW_ALLOW_GITATTRIBUTES=1 "${GIT_MELD}" HEAD~1 HEAD >/dev/null 2>&1 || ga_ovr_rc=$?
if [ "${ga_ovr_rc}" -eq 0 ]; then
   pass ".gitattributes change tolerated with GIT_REVIEW_ALLOW_GITATTRIBUTES=1"
else
   fail ".gitattributes override did not allow the review (rc='${ga_ovr_rc}')"
fi

## A submodule's own changed files are reviewed recursively by re-running the
## tool as the submodule's external diff, so a changed submodule file surfaces.
new_repo
smr="${work}/smr"
git init -q "${smr}"
( cd "${smr}"; git config user.email t@example.com; git config user.name test; printf '%s\n' "v1" >r.txt; git add -A; git commit -qm a; printf '%s\n' "v2 SUBFILECHANGED" >r.txt; git add -A; git commit -qm b )
git -c protocol.file.allow=always submodule add -q "${smr}" smr 2>/dev/null
git commit -qm addsmr
( cd smr; git checkout -q HEAD~1 )
git add smr
git commit -qm 'bump smr'
smr_out="$( git -c "diff.external=${GIT_MELD}" diff HEAD~1 HEAD 2>&1 )$(cat "${meld_log}")"
if grep --quiet --extended-regexp 'SUBFILECHANGED|r\.txt|DISPLAY:' <<< "${smr_out}"; then
   pass "submodule changed file reviewed recursively"
else
   fail "submodule inner file not surfaced by recursion; saw: $(printf '%s' "${smr_out}"|tr '\n' '|'|cut -c1-160)"
fi

## --- symlink add / delete / type-change (read_target sides) ---
new_repo; ln -s /some/target newlink; git add -A; git commit -qm x
review "symlink add surfaced"          'SYMLINK|/some/target'
new_repo; ln -s /gone existing; git add -A; git commit -qm addlink; rm existing; git add -A; git commit -qm x
review "symlink delete surfaced"       'SYMLINK|none'
new_repo; ln -s /old/target dl; git add -A; git commit -qm addlink; rm dl; printf '%s\n' "now regular" > dl; git add -A; git commit -qm x
review "symlink->regular type change"  'SYMLINK|regular file'

## --- fail-open regression: a .gitattributes change buried in a change set whose
## name list EXCEEDS the 64KB pipe buffer must still fail closed. A
## 'printf | grep -q' gate exits on the first match ('.gitattributes' sorts near
## the top), leaving printf blocked with >64KB unwritten -> SIGPIPE -> under
## pipefail the pipeline is non-zero and the match is masked (fail OPEN). The
## fixed gate fails closed FAST here, in the re-dispatch preflight, before any
## per-file diff (long names keep the file count -- and viewer stubs on a
## regression -- manageable while still crossing the buffer).
new_repo
printf -v ga_pfx 'x%.0s' $(seq 1 110)
i=1; while [ "${i}" -le 700 ]; do printf '%s\n' "v1" > "${ga_pfx}_${i}.txt"; i=$((i+1)); done
git add -A; git commit -qm manyfiles
i=1; while [ "${i}" -le 700 ]; do printf '%s\n' "v2" > "${ga_pfx}_${i}.txt"; i=$((i+1)); done
printf '%s\n' "*.md diff" > .gitattributes
git add -A; git commit -qm 'big change plus attr'
bigattr_rc=0
"${GIT_MELD}" HEAD~1 HEAD >/dev/null 2>&1 || bigattr_rc=$?
if [ "${bigattr_rc}" -ne 0 ]; then
   pass ".gitattributes buried in a >64KB name list still fails closed"
else
   fail ".gitattributes in a >64KB name list FAILED OPEN"
fi

## --- fail-open regression: a .gitattributes inside a NON-ASCII-named directory
## must also fail closed. git QUOTES such a path in 'git diff --name-only'
## (core.quotePath), so a text/anchored match misses it while git still applies
## the file; the gate reads raw '-z' NUL-separated names instead. ---
new_repo
mkdir "$( printf '%s' "m"$'\xc3\xb6'"r" )"
printf '%s\n' "*.md diff" > "$( printf '%s' "m"$'\xc3\xb6'"r" )/.gitattributes"
git add -A; git commit -qm 'attr in non-ascii dir'
nonascii_rc=0
"${GIT_MELD}" HEAD~1 HEAD >/dev/null 2>&1 || nonascii_rc=$?
if [ "${nonascii_rc}" -ne 0 ]; then
   pass ".gitattributes in a non-ASCII dir fails closed (quotePath)"
else
   fail ".gitattributes in a non-ASCII dir FAILED OPEN (quotePath)"
fi

## --- submodule bump that changes .gitattributes fails closed (the recursion
## re-applies the gate, which the external-diff mode would otherwise bypass) ---
new_repo
smga="${work}/smga"; git init -q "${smga}"; ( cd "${smga}"; git config user.email t@example.com; git config user.name test; printf '%s\n' "a">sf; git add -A; git commit -qm a; printf '%s\n' "b">sf; printf '%s\n' "*.md diff">.gitattributes; git add -A; git commit -qm 'b+attr' )
git -c protocol.file.allow=always submodule add -q "${smga}" smga 2>/dev/null; git commit -qm addsmga
( cd smga; git checkout -q HEAD~1 ); git add smga; git commit -qm bumpsmga
smga_rc=0
"${GIT_MELD}" HEAD~1 HEAD >/dev/null 2>&1 || smga_rc=$?
if [ "${smga_rc}" -ne 0 ]; then
   pass "submodule .gitattributes change fails closed in recursion"
else
   fail "submodule .gitattributes change did NOT fail closed"
fi

## --- a DANGLING real symlink (working-tree side) still shows its target;
## read_target must test -L before -e/-s (which follow the link) ---
new_repo; git config core.symlinks true
printf '%s\n' "was a file" > slk; git add -A; git commit -qm base
rm slk; ln -s /nonexistent/DANGLING-TGT slk
dangle_out="$( git -c "diff.external=${GIT_MELD}" diff 2>&1 || true )"
if grep --quiet 'DANGLING-TGT' <<< "${dangle_out}"; then
   pass "dangling real symlink target shown (not '(none)')"
else
   fail "dangling symlink target hidden; saw: $(printf '%s' "${dangle_out}"|tr '\n' '|'|cut -c1-160)"
fi

## --- malicious FILENAMES (git_review_scan_path) ---
## A bidi-override in the filename is warned (suspicious, rc 1), review proceeds.
new_repo; bidi_name="$(printf '%s' "safe"$'\xe2\x80\xae'"dnekot.txt")"; printf '%s\n' "x" > "${bidi_name}"; git add -A; git commit -qm x
review "bidi filename warned"          'suspicious|unicode-show'
## A tab in the filename triggers the forgery warning.
new_repo; tab_name="$(printf '%s' "has"$'\t'"tab.txt")"; printf '%s\n' "x" > "${tab_name}"; git add -A; git commit -qm x
review "tab-in-filename warned"        'tab or newline'
## An undecodable (non-UTF-8) filename FAILS CLOSED before any viewer opens.
new_repo; bad_name="$(printf '%s' "bad"$'\xff'".txt")"; printf '%s\n' "x" > "${bad_name}"; git add -A; git commit -qm x
true >"${meld_log}"
badname_out="$( git -c "diff.external=${GIT_MELD}" diff HEAD~1 HEAD 2>&1 || true )"
if grep --quiet --ignore-case --extended-regexp 'suspicious|undecodable' <<< "${badname_out}" && ! grep --quiet 'DISPLAY:' "${meld_log}"; then
   pass "undecodable filename fails closed (viewer never opened)"
else
   fail "undecodable filename NOT fail-closed (meld_log: $(tr '\n' '|' < "${meld_log}"))"
fi

## --- over-long line (>5000 chars) warning ---
new_repo; head -c 6000 /dev/zero | tr '\0' 'x' > longline.txt; printf '%s\n' '' >> longline.txt; git add -A; git commit -qm x
review "over-long line warned"         'char line|truncate'
## Zero-width characters count too.
new_repo; head -c 6000 /dev/zero | sed 's/\x00/\xe2\x80\x8b/g' > longline.txt; printf '%s\n' '' >> longline.txt; git add -A; git commit -qm x
review "over-long zero-width line warned" 'char line|truncate'
## A tab takes up to 8 columns.
new_repo; head -c 700 /dev/zero | tr '\0' '\t' > longline.txt; printf '%s\n' 'x' >> longline.txt; git add -A; git commit -qm x
review "over-long tab line warned"     'char line|truncate'

## --- binary blob in driver mode: --stat only, viewer NOT opened ---
new_repo; { printf '%s\0' 'a'; printf '%s\n' 'b'; } > bin.dat; git add -A; git commit -qm x
true >"${meld_log}"
bin_out="$( git -c "diff.external=${GIT_MELD}" diff HEAD~1 HEAD 2>&1 || true )"
if grep --quiet --ignore-case 'BINARY' <<< "${bin_out}" && ! grep --quiet 'DISPLAY:' "${meld_log}"; then
   pass "binary blob shown --stat only, viewer never opened (driver mode)"
else
   fail "binary blob handling wrong (meld_log: $(tr '\n' '|' < "${meld_log}"))"
fi

## --- submodule ADD ("no inner diff") ---
new_repo
smadd="${work}/smadd"; git init -q "${smadd}"; ( cd "${smadd}"; git config user.email t@example.com; git config user.name test; printf '%s\n' "s">x; git add -A; git commit -qm s )
git -c protocol.file.allow=always submodule add -q "${smadd}" addmod 2>/dev/null; git commit -qm 'add submodule'
addmod_out="$( git -c "diff.external=${GIT_MELD}" diff HEAD~1 HEAD 2>&1 || true )"
if grep --quiet --ignore-case 'added or removed' <<< "${addmod_out}"; then
   pass "submodule add surfaced (no inner diff)"
else
   fail "submodule add not surfaced; saw: $(printf '%s' "${addmod_out}"|tr '\n' '|'|cut -c1-160)"
fi

## --- uninitialized submodule fails closed ---
new_repo
smde="${work}/smde"; git init -q "${smde}"; ( cd "${smde}"; git config user.email t@example.com; git config user.name test; printf '%s\n' "1">x; git add -A; git commit -qm a; printf '%s\n' "2">x; git add -A; git commit -qm b )
git -c protocol.file.allow=always submodule add -q "${smde}" demod 2>/dev/null; git commit -qm adddemod
( cd demod; git checkout -q HEAD~1 ); git add demod; git commit -qm bump
git submodule deinit -f demod >/dev/null 2>&1
deinit_out="$( git -c "diff.external=${GIT_MELD}" diff HEAD~1 HEAD 2>&1 || true )"
if grep --quiet --ignore-case 'not an initialized' <<< "${deinit_out}"; then
   pass "uninitialized submodule fails closed"
else
   fail "uninitialized submodule not fail-closed; saw: $(printf '%s' "${deinit_out}"|tr '\n' '|'|cut -c1-160)"
fi

## --- unmerged/conflict path (driver single-arg branch) ---
## Per the GIT_EXTERNAL_DIFF contract git invokes the driver with ONE arg (the
## path) for an unmerged path; modern git actually renders --cc itself and does
## not call it, so exercise the branch the way the contract specifies -- a direct
## 1-arg invocation over a real conflicted path.
new_repo
git switch -q -c feat; printf '%s\n' "FEAT" > b.txt; git add -A; git commit -qm feat
git switch -q master; printf '%s\n' "MAIN" > b.txt; git add -A; git commit -qm main
git merge feat >/dev/null 2>&1 || true
um_rc=0
unmerged_out="$( GIT_DIFF_PATH_TOTAL=1 "${GIT_MELD}" b.txt 2>&1 )" || um_rc=$?
git merge --abort >/dev/null 2>&1 || true
if grep --quiet --ignore-case 'unmerged' <<< "${unmerged_out}"; then
   pass "unmerged conflict path surfaced (single-arg driver branch)"
else
   fail "unmerged path not surfaced (rc='${um_rc}'); saw: $(printf '%s' "${unmerged_out}"|tr '\n' '|'|cut -c1-160)"
fi

## --- GIT_REVIEW_UNICODE_NONFATAL deferral (git-diff-review run DIRECTLY) ---
gdr="$( dirname -- "${GIT_MELD}" )/git-diff-review"
if [ -x "${gdr}" ]; then
   new_repo; printf '%s\n' "ok" > u.txt; git add -A; git commit -qm base; printf '%s\n' "x "$'\xff\xfe'" y" > u.txt; git add -A; git commit -qm bad
   nf_rc=0
   nf_out="$( GIT_REVIEW_UNICODE_NONFATAL=1 "${gdr}" HEAD~1 HEAD 2>&1 )" || nf_rc=$?
   if [ "${nf_rc}" -ne 0 ] && grep --quiet 'GIT_REVIEW_UNICODE_NONFATAL was set' <<< "${nf_out}"; then
      pass "git-diff-review NONFATAL defers then fails at the end"
   else
      fail "NONFATAL deferral wrong (rc='${nf_rc}'); saw: $(printf '%s' "${nf_out}"|tr '\n' '|'|cut -c1-160)"
   fi
fi

## --- recursion-depth guard (git_external_level > 2 -> abort rc 255) ---
## Simulate git invoking the driver already two levels deep, as a nested-
## submodule recursion would; the next increment (3) must abort the diff loop.
new_repo; printf '%s\n' "old" > "${work}/rold"; printf '%s\n' "new" > "${work}/rnew"
rec_rc=0
rec_out="$( GIT_DIFF_PATH_TOTAL=1 git_external_level=2 "${GIT_MELD}" \
   a.sh "${work}/rold" 0000000000000000000000000000000000000000 100644 \
        "${work}/rnew" 1111111111111111111111111111111111111111 100644 2>&1 )" || rec_rc=$?
if [ "${rec_rc}" -eq 255 ] && grep --quiet --ignore-case --extended-regexp 'recursion depth|diff loop' <<< "${rec_out}"; then
   pass "recursion depth guard aborts at level > 2 (rc 255)"
else
   fail "recursion guard wrong (rc='${rec_rc}'); saw: $(printf '%s' "${rec_out}"|tr '\n' '|'|cut -c1-160)"
fi

## --- unexpected-mode warning (driver mode, non-octal mode arg) ---
new_repo; printf '%s\n' "old" > "${work}/mo"; printf '%s\n' "new" > "${work}/mn"
mode_out="$( GIT_DIFF_PATH_TOTAL=1 "${GIT_MELD}" \
   a.sh "${work}/mo" 0000000000000000000000000000000000000000 888888 \
        "${work}/mn" 1111111111111111111111111111111111111111 888888 2>&1 || true )"
if grep --quiet --ignore-case 'unexpected mode' <<< "${mode_out}"; then
   pass "unexpected mode warned (driver mode)"
else
   fail "unexpected mode not warned; saw: $(printf '%s' "${mode_out}"|tr '\n' '|'|cut -c1-160)"
fi

## --- kdiff3 exiting NON-ZERO must not abort the review ---
## kdiff3 returns exit 1 whenever its two inputs differ (diff(1) convention) and
## every reviewed file differs, so an un-swallowed exit made git report "external
## diff died" and abort the WHOLE batch review on the first changed file.
## git-kdiff3's display_regular_file must swallow it ('|| true'). Only kdiff3 is
## asserted: meld returns 0 on close, so git-meld deliberately does NOT swallow
## (an actual meld error should surface, not be hidden); git-diff-review is
## textual with no viewer to swallow. The runner loops this suite over both.
case "$( basename -- "${GIT_MELD}" )" in
   git-kdiff3)
      nz_gui='kdiff3'
      ;;
   *)
      nz_gui=''
      ;;
esac
if [ -n "${nz_gui}" ]; then
   new_repo; printf '%s\n' "#!/bin/sh" "echo changed" >a.sh; git add -A; git commit -qm x
   ## Stub kdiff3 to FAIL, mimicking its exit-1-on-differ.
   cat >"${work}/bin/${nz_gui}" <<EOF
#!/bin/bash
printf 'DISPLAY:%s\n' "\$*" >>"${meld_log}"
exit 1
EOF
   chmod +x "${work}/bin/${nz_gui}"
   true >"${meld_log}"
   nz_rc=0
   nz_out="$( git -c "diff.external=${GIT_MELD}" diff HEAD~1 HEAD 2>&1 )" || nz_rc=$?
   if [ "${nz_rc}" -eq 0 ] \
      && grep --quiet 'DISPLAY:' "${meld_log}" \
      && ! grep --quiet --ignore-case --extended-regexp 'external diff died|fatal' <<< "${nz_out}"; then
      pass "viewer exit!=0 does not abort review (${nz_gui})"
   else
      fail "viewer exit!=0 aborted review (${nz_gui}, rc='${nz_rc}'); saw: $(printf '%s' "${nz_out}"|tr '\n' '|'|cut -c1-160)"
   fi
fi

printf '%s\n' "" "==== FAILURES: ${fails} ===="
rm -rf "${work}"; exit "${fails}"
