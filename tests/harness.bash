#!/usr/bin/env bash
# Fixture harness for `pinned` -- drives a STUBBED COPY of the real script.
#
#     bash tests/harness.bash
#     prove -v -e bash tests/harness.bash    (TAP::Harness 3.50+ reads TAP 14)
# stdout is one TAP 14 stream: test points, `# ` comment lines (section headers,
# failure detail, the summary after the plan) and nothing else.
# It runs inside the Claude Code sandbox. One part needs the sandbox off: S20's
# behavioral half drives a real pty, which the sandbox refuses, so a sandboxed
# run skips it and names it again in the summary after the plan. Run it
# sandbox-off before a public release (pushing its tag).
#
# The scratch dir is agents-tests in the per-user temp dir (getconf
# DARWIN_USER_TEMP_DIR), not $TMPDIR: Claude Code points TMPDIR under
# /private/tmp, a world-writable ancestor the mode checks under test rightly
# refuse. A sandbox that keeps the rest of the per-user temp dir closed can open
# that one folder; without it the temp dir itself is used. Every git call here is
# `git -C <absolute path>` and S8 asserts the fixture's own toplevel first, so
# a denied init fails loudly instead of silently operating on a PARENT
# repository.
#
# WHY A STUB: pinned is a root tool. The copy in the scratch dir is seded at
# EXACTLY the root/ownership seams, and nothing else:
#   1. the self-elevation `if [ "$EUID" -ne 0 ]` gates -> `if false`
#      (no exec sudo; the ceremony body runs in this process)
#   2. require_root's EUID/SUDO_USER checks -> inv="$(id -un)"
#   3. the owner allowlist `root:*)` -> `root:*|<user>:*)` in
#      verify_root_owned_path and verify_record_file (the MODE half of both
#      checks stays intact and is exercised: 0750 ancestry, non-group-writable
#      records)
#   4. `install -o root -g ...` / `chown root:...` -> plain install / no-op
#   5. `read -r answer </dev/tty` -> read from stdin, so ceremonies are
#      driven by $ANS (each diff pager sits behind an Enter-gate, so a
#      gated review consumes one extra line -- blank -- before its y/N)
#   6. log_action's `logger -t pinned` -> no-op, so fixture ceremonies never
#      land in the machine's real approval history
# A SECOND stub (the preview one, S8h) keeps the elevation gate live and
# replaces sudo itself; its four extra seams are documented where it is built.
# Every anchor is counted in the source BEFORE the sed (see need()), so a
# drifting script aborts the harness loudly instead of silently testing a
# no-op stub. INSTALL_TARGET, PINNED_ROOT and PINNED_MACHINE_POLICY are
# compile-time constants in the real script, so they are anchored and
# rewritten by the sed like any other (INSTALL_TARGET per stub copy: each one
# bakes the elevation target its sections need). Nothing here touches
# /var/db/pinned, /etc, or any live system state.
#
# canon_path / encode / decode / write_slot_state are unit-driven through a
# PROBE: the stub truncated before its first action (a pure function library)
# is sourced, then one function is called by name.
#
# KNOWN COVERAGE GAPS (deliberate):
#   - no real sudo, so the sudoers digest pin and `setup` are untested here.
#     The one piece of setup that is covered is its interpreter guard (S17),
#     reached through the PROBE as a function plus a source-level check of
#     where do_setup calls it
#   - the preview's mirrored copies of review --step's refusals stay
#     untested (S8e covers the root-side originals, which are the
#     authoritative half)
#   - `signer` and `sign` with an SSH agent. Signed-tag approval is covered
#     with throwaway key files (S32); more than one tag at once is not
#   - the verified copy as ROOT: here the repository and the reader have one
#     owner, so what is untested is upload-pack serving a repository another
#     account owns. S32 covers the copy itself
#   - the group-read tier (0750 root:_<user>-pinned) cannot be built without
#     root: the stub always takes ensure_tree's no-group 0700 branch
#   - the OWNER half of verify's exit-30 invariant is never driven through a
#     FILE: every fixture is owned by the harness user, who IS the tier, and
#     chowning one to a third account needs root. The decision itself is
#     covered as a predicate instead (S3b drives owner_admitted through the
#     PROBE, root-only owners included) plus a source-level check that
#     do_verify still calls it; what stays uncovered is only that owner
#     read and the wording of the two refusals. The MODE half is real (S3)
#   - blake2b/blake3 algorithms are not exercised (sha256 only)
#   - `status <repo>`'s dirty-tree warning (S32 has the preview's note)
#
# S8's first case is a REGRESSION test: a first-ever repo approval (no slot
# dir yet) must succeed. This harness caught it refusing on delivery day --
# the same not-yet-created-slot ancestry defect review --file had -- and
# the fix landed with the harness. Details at the S8 comment.

set -euo pipefail
export LC_ALL=C   # byte semantics for the encode/decode round-trips

HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
SRC="$(dirname "$HERE")/pinned"
PASS=0 FAIL=0 SKIP=0 TESTS=0
SKIPPED_LIST=""

# A TAP description escaped so it can never start a directive or a new line:
# `\` -> `\\`, then `#` -> `\#`, each newline (or CR) -> one space. A loop, not
# ${s//\\/...}: the replacement's backslash handling differs between bash 3.2
# and 5.2+ (patsub_replacement), and only a loop reads the same under both.
tap_desc() {
  local nl=$'\n' cr=$'\r' s out="" c
  s="${1//"$nl"/ }"
  s="${s//"$cr"/ }"
  case "$s" in
    *[\\#]*)
      while [ -n "$s" ]; do
        c="${s:0:1}" s="${s:1}"
        case "$c" in '\'|'#') out="$out\\$c" ;; *) out="$out$c" ;; esac
      done ;;
    *) out="$s" ;;
  esac
  printf '%s' "$out"
}
# Every line a human reads is a `# ` comment, so no bare text can ever pass
# for a test point.
say() {
  local l
  while IFS= read -r l; do printf '#%s\n' "${l:+ $l}"; done <<<"$*"
}
ok() { PASS=$((PASS + 1)) TESTS=$((TESTS + 1)); printf 'ok %d - %s\n' "$TESTS" "$(tap_desc "$1")"; }
fail() { # label [detail...] -- each detail lands in comment lines under the not ok
  FAIL=$((FAIL + 1)) TESTS=$((TESTS + 1))
  printf 'not ok %d - %s\n' "$TESTS" "$(tap_desc "$1")"
  shift
  local d
  for d in "$@"; do say "$d"; done
}
# A skipped case is counted and named again in the summary after the plan, so
# a run that left something out says so where the result is read.
skip() { # label reason
  SKIP=$((SKIP + 1)) TESTS=$((TESTS + 1))
  SKIPPED_LIST="${SKIPPED_LIST}  skipped: $1 ($2)"$'\n'
  printf 'ok %d - %s # skip %s\n' "$TESTS" "$(tap_desc "$1")" "$(tap_desc "$2")"
}
# Setup that cannot continue: the TAP bail-out, then a non-zero exit.
bail() { local nl=$'\n'; printf 'Bail out! %s\n' "${1//"$nl"/ }"; exit 2; }

# A literal backslash, octal-spelled, for the expected form of pinned's
# escapes ("${BS}u{1B}"): no quoting layer can reinterpret it.
BS="$(printf '\134')"

assert_exit() { # got want label
  if [ "$1" = "$2" ]; then ok "$3"; else fail "$3" "exit $1, want $2"; fi
}
assert_eq() { # got want label
  if [ "$1" = "$2" ]; then ok "$3"; else fail "$3" "got:  '$1'" "want: '$2'"; fi
}
assert_contains() { # file needle label
  if grep -qF -e "$2" "$1"; then ok "$3"; else fail "$3" "no '$2' in output"; fi
}
assert_missing() { # file needle label
  if grep -qF -e "$2" "$1"; then fail "$3" "unexpected '$2' in output"; else ok "$3"; fi
}
assert_line() { # file line label -- the needle is one whole line of the output
  if grep -qxF -e "$2" "$1"; then ok "$3"; else fail "$3" "no line '$2' in output"; fi
}
# The self-elevation handoff argv is pretty-printed one flag-group per line
# (trailing ` \`, aligned padding) so a long review reads as a list. This joins
# those continuation lines back into one logical, single-spaced command so the
# "exact argv disclosed pre-auth" checks stay exact without pinning the cosmetic
# layout. The needle is the old single-line argv.
assert_shows_cmd() { # file single-line-argv label
  local norm
  norm="$(awk '
    { l=$0; sub(/^[ \t]+/,"",l)
      buf=(buf=="" ? l : buf " " l)
      if (buf ~ /\\$/) sub(/\\[ \t]*$/,"",buf)
      else { print buf; buf="" }
    }
    END { if (buf!="") print buf }' "$1" | tr -s ' ')"
  if printf '%s\n' "$norm" | grep -qF -e "$2"; then ok "$3"; else fail "$3" "no '$2' in normalized argv"; fi
}
assert_before() { # file first-needle second-needle label -- ORDER on the page
  # Some displays are only correct in one order (orientation, then the thing
  # under decision, then the gate), and every needle being present says
  # nothing about that. Both must appear, first strictly above second.
  local a b
  a="$(grep -nF -m1 -e "$2" "$1" | cut -d: -f1)"
  b="$(grep -nF -m1 -e "$3" "$1" | cut -d: -f1)"
  if [ -n "$a" ] && [ -n "$b" ] && [ "$a" -lt "$b" ]; then
    ok "$4"
  else
    fail "$4" "line of '$2' = ${a:-none}, of '$3' = ${b:-none}"
  fi
}
# The line directly under the first line that is exactly $2: a list row's
# reason line belongs under that row and no other.
next_line() { # file exact-line
  ROW="$2" awk 'f { print; exit } $0 == ENVIRON["ROW"] { f = 1 }' "$1"
}
# The $3 lines directly above the first line that starts with $2, each ended
# by `|`: a gate or a question holds no value of its own, so the rows it
# decides about must be the lines right above it, in order. (A gate's answer
# is not echoed here, so whatever prints next continues the gate's line;
# matching on the line's start still finds it.)
lines_before() { # file line-prefix n
  PFX="$2" N="$3" awk '
    index($0, ENVIRON["PFX"]) == 1 {
      for (i = NR - ENVIRON["N"]; i < NR; i++) if (i > 0) printf "%s|", h[i % 64]
      exit
    }
    { h[NR % 64] = $0 }' "$1"
}
assert_file() { # path label
  if [ -f "$1" ]; then ok "$2"; else fail "$2" "no such file: $1"; fi
}
assert_absent() { # path label
  if [ -e "$1" ]; then fail "$2" "still present: $1"; else ok "$2"; fi
}

printf 'TAP version 14\n'
[ -f "$SRC" ] || bail "no pinned script at $SRC"
command -v git >/dev/null 2>&1 || bail "git is required for S8"

# --- stub construction ------------------------------------------------------

SCRATCH_BASE="$(getconf DARWIN_USER_TEMP_DIR 2>/dev/null)" || SCRATCH_BASE="${TMPDIR:-/tmp}"
mkdir -p "${SCRATCH_BASE%/}/agents-tests" 2>/dev/null || true
[ -d "${SCRATCH_BASE%/}/agents-tests" ] && SCRATCH_BASE="${SCRATCH_BASE%/}/agents-tests"
FIX="$(mktemp -d "${SCRATCH_BASE%/}/pinned-harness.XXXXXX")" ||
  bail "cannot create a fixture directory in ${SCRATCH_BASE%/} (a sandbox that closes the per-user temp directory must open its agents-tests directory for reading and writing)"
FIX="$(cd "$FIX" && pwd -P)"
STUB="$FIX/pinned-stub"
LIB="$FIX/pinned-lib.bash"
PROBE="$FIX/probe"
OUT="$FIX/out"
ERRF="$FIX/err"
SUB="$FIX/subjects"
USERNAME="$(id -un)"
ANS=""
RC=0
POUT=""
# The preview stub's env seam (see run_preview); empty = a tty.
NOTTY=""

# Fixture paths for the constants the sed below bakes into the stub. They
# are plain shell variables here -- the harness uses them to build and inspect
# fixture state; exporting them would do nothing, since the stub does not
# read the environment for any of them.
PINNED_ROOT="$FIX/pinroot"
# The main stub's elevation target: nothing there, so the every-invocation
# re-verify of the installed copy has nothing to walk. The preview stubs bake
# their own (see their construction).
INSTALL_TARGET="$FIX/no-such-install"
# The OPTIONAL machine tier of the ignorable policy, pointed at the fixture
# instead of /etc/pinned so the harness never reads (or needs) machine state.
# Absent by default: most sections want "no machine constraint".
PINNED_MACHINE_POLICY="$FIX/etc-pinned/ignorable.json"
POLICY_USER="$PINNED_ROOT/$USERNAME/policy/ignorable.json"

need() { # regex count label -- the sed anchors must still exist, exactly
  local n
  n="$(grep -c -e "$1" "$SRC" || true)"
  [ "$n" = "$2" ] && return 0
  say "pattern /$1/ matched $n line(s) in $SRC, want $2"
  say "the harness cannot stub a script it no longer recognizes; fix the anchor"
  bail "STUB ANCHOR DRIFT: $3"
}

need 'if \[ "\$EUID" -ne 0 \]; then'                        2 'self-elevation gates'
need '^  \[ "\$EUID" -eq 0 \] ||'                           1 'require_root EUID check'
need '^  inv="\${SUDO_USER:-}"$'                            1 'require_root SUDO_USER read'
need '^  \[ -n "\$inv" \] ||'                               1 'require_root sudo check'
need '^    root:\*) ;;$'                                    2 'owner allowlists'
need '^PINNED_ROOT=/var/db/pinned$'                         1 'pin-root constant'
need '^PINNED_MACHINE_POLICY=/etc/pinned/ignorable.json$'   1 'machine-policy constant'
# Rewritten per stub copy below, and by nix/module.nix at eval time.
need '^INSTALL_TARGET=/usr/local/sbin/pinned$'              1 'install-target constant'
# Not stubbed for the main copy -- the fixtures want the source default
# (empty, so the owner invariant is tier-or-root). Anchored because two
# things rewrite this exact line: nix/module.nix, which bakes the list at
# eval time, and S3b, which does the same to a library copy to drive
# owner_admitted. If the shape drifts here the module silently stops
# widening anything, and every lock-owned file starts failing verify on a
# machine that declared one.
need '^PINNED_ROOT_ONLY_OWNERS=$'                          1 'root-only-owners constant'
need '^  install -d -m 755 -o root -g wheel "\$PINNED_ROOT"$'  1 'pin-root install'
need '-o root -g "\$TREE_GRP" '                             4 'slot-tree installs'
need '^  chown -R "root:\$TREE_GRP"'                        1 'tree chown sweep'
need 'chown "root:\$TREE_GRP"'                              5 'record chowns'
need '^  logger -t pinned '                                 1 'audit-log call'
need '</dev/tty'                                            18 'tty reads (13 confirms + the shared gate + 4 inside drain_tty)'
need '^ *read -r answer </dev/tty$'                         13 'ceremony tty reads'
need '^    if ! read -r answer </dev/tty; then$'             1 'the shared gate tty read'
need '^gate_answer() { # <rendered gate line>$' 1 'the shared gate helper'
need '^ *drain_tty$'                                        14 'a drain before every ceremony tty read'
need '^  saved="\$(stty -g </dev/tty 2>/dev/null)" || return 0$' 1 'drain_tty entry'
need '^# ---- setup ---'                                    1 'library cut marker'
need '^#!/bin/bash -p$'                                     1 'pinned shebang'
# The preview stub's own anchors (see its construction below).
need 'exec sudo -- "\$elev" "\$action" "\$@"'               3 'self-elevation exec sites'
need '^        exec sudo -- "\$elev" "\$action" "\$@"$'        1 'the --words exec site'
need 'verify_ancestry "\$elev" || exit 1'                   2 'elevation-target ancestry walks'
need '^  verify_ancestry "\$INSTALL_TARGET" || exit 1$'     1 'install-target ancestry walk'
need 'if \[ ! -t 0 \]; then'                                1 'no-tty refusal'

# ...one of them being line 1. The script pins /bin/bash because sudo hands
# root the caller's PATH (see the comment above its PATH export), but a
# FIXTURE copy must run wherever the harness runs -- NixOS has no /bin/bash.
# So the stub is pointed at whichever bash is executing this file, keeping
# -p so it starts the way the shipped script does, which also
# makes the compatibility floor a deliberate choice rather than an accident:
#     bash tests/harness.bash        the bash on your PATH
#     /bin/bash tests/harness.bash   the 3.2 floor the script is written to
HARNESS_BASH="${BASH:-bash}"

# ---------------------------------------------------------------------------
say "S0: the bash 3.2 parse floor"
# ---------------------------------------------------------------------------
# Choosing the harness interpreter proves nothing on its own: run under a 5.x
# on PATH, every section below passes while the script the shebang names
# refuses to start. `bash -n` parses the SOURCE under that interpreter without
# running a line of it, which is exactly what catches a 4.x-ism (an
# associative array, [[ -v ]], mapfile) landing in a script whose floor is
# macOS's sealed /bin/bash. Where there is no /bin/bash the floor cannot be
# measured, so the check says so rather than passing quietly.
if [ -x /bin/bash ]; then
  if /bin/bash -n "$SRC" 2>"$ERRF"; then
    ok "the script parses under /bin/bash (the 3.2 floor)"
  else
    fail "the script parses under /bin/bash (the 3.2 floor)" "$(cat "$ERRF")"
  fi
else
  skip "S0" "no /bin/bash -- the 3.2 floor is unmeasurable here"
fi

# The PATH line the Nix module writes into the installed script (its `to`
# value in nix/module.nix, which replaces the source's OS default), baked
# into every stub the same way, so a stub runs the programs the installed
# tool runs. On a nix-darwin host that puts the system profile's git ahead
# of Apple's /usr/bin/git, a stub that asks xcrun which git to run and,
# sandboxed, takes about two seconds a call and prints cache errors (xcrun
# cannot write its cache in the per-user temp folder). Without a system
# profile, PATH falls through to the OS default, as the source's does.
MODULE_NIX="$(dirname "$HERE")/nix/module.nix"
STUB_PATH="$(sed -n 's/^ *to = "\\nexport PATH=\([^"\\]*\)\\n";$/\1/p' "$MODULE_NIX")"
case "$STUB_PATH" in
  ''|*$'\n'*|*'#'*|*"'"*|*'&'*|*'\'*)
    bail "MODULE ANCHOR DRIFT: want one PATH line in $MODULE_NIX, got '$STUB_PATH'" ;;
esac

# The seams both stubs share. Held in an array because a SECOND stub (the
# preview one built further down) needs exactly these and a different
# elevation seam -- two copies of this list would drift.
STUB_SED=(
    -e "1s#^\#!/bin/bash -p\$#\#!$HARNESS_BASH -p#"
    -e "s#^export PATH=/usr/bin:/bin:/usr/sbin:/sbin\$#export PATH=$STUB_PATH#"
    -e "s#^PINNED_ROOT=/var/db/pinned\$#PINNED_ROOT='$PINNED_ROOT'#"
    -e "s#^PINNED_MACHINE_POLICY=/etc/pinned/ignorable.json\$#PINNED_MACHINE_POLICY='$PINNED_MACHINE_POLICY'#"
    -e 's/^  \[ "\$EUID" -eq 0 \] ||.*/  :/'
    -e 's/^  inv="\${SUDO_USER:-}"$/  inv="$(id -un)"/'
    -e 's/^  \[ -n "\$inv" \] ||.*/  :/'
    -e "s/^    root:\\*) ;;\$/    root:*|${USERNAME}:*) ;;/"
    -e 's/^  install -d -m 755 -o root -g wheel "\$PINNED_ROOT"$/  install -d -m 755 "$PINNED_ROOT"/'
    -e 's/-o root -g "\$TREE_GRP" //g'
    -e 's/^\( *\)chown -R "root:\$TREE_GRP".*/\1:/'
    -e 's/^\( *\)chown "root:\$TREE_GRP".*/\1:/'
    -e 's/^  logger -t pinned .*/  :/'
    # 11. drain_tty -> a no-op, BEFORE the tty strip below. Left to that
    #     strip the function would still be entered, and its `cat` would then
    #     read the harness's own stdin -- eating the very $ANS the ceremony
    #     under test is about to read. Seaming the entry line is also the
    #     honest thing: the drain is a TERMINAL operation, and there is no
    #     terminal here, so the stub states that rather than half-running it.
    #     Its live behavior is covered separately, under a real pty (S20).
    -e 's/^  saved="\$(stty -g <\/dev\/tty 2>\/dev\/null)" || return 0$/  return 0/'
    -e 's#</dev/tty##g'
)
sed "${STUB_SED[@]}" \
    -e "s#^INSTALL_TARGET=/usr/local/sbin/pinned\$#INSTALL_TARGET='$INSTALL_TARGET'#" \
    -e 's/if \[ "\$EUID" -ne 0 \]; then/if false; then/' \
    "$SRC" > "$STUB"
chmod 755 "$STUB"

# Post-conditions: the seds actually landed (a silently-unapplied sed would
# turn every ceremony test into a hang or a sudo prompt).
if grep -q '^PINNED_ROOT=/var/db/pinned$' "$STUB"; then
  bail "STUB SED FAILED: the real pin root survives"
fi
if grep -q '^PINNED_MACHINE_POLICY=/etc/pinned/ignorable.json$' "$STUB"; then
  bail "STUB SED FAILED: the real machine policy path survives"
fi
if ! grep -q "^INSTALL_TARGET='$INSTALL_TARGET'\$" "$STUB"; then
  bail "STUB SED FAILED: the install target was not baked"
fi
if grep -q '</dev/tty' "$STUB"; then bail "STUB SED FAILED: /dev/tty survives"; fi
if [ "$(grep -cxF "export PATH=$STUB_PATH" "$STUB")" != 1 ]; then
  bail "STUB SED FAILED: the module's PATH line was not baked"
fi
if ! grep -q '^drain_tty() {$' "$STUB" || ! grep -q '^  return 0$' "$STUB"; then
  bail "STUB SED FAILED: drain_tty was not neutralized"
fi
if [ "$(grep -c 'if false; then' "$STUB")" != 2 ]; then bail "STUB SED FAILED: elevation gates"; fi
if grep -q '^  logger -t pinned ' "$STUB"; then bail "STUB SED FAILED: logger survives"; fi
if [ "$(head -n1 "$STUB")" != "#!$HARNESS_BASH -p" ]; then
  bail "STUB SED FAILED: the stub shebang still reads $(head -n1 "$STUB")"
fi

# --- the preview stub -------------------------------------------------------
# The main stub's `if false` elevation seam means the ceremony body runs and
# the PRE-SUDO half never does. This second copy covers that half: the
# elevation gate stays LIVE (this process is not root, so the
# gate is taken for real) and only sudo itself is replaced -- `exec sudo ...`
# becomes `exit 97`, a status nothing else in the script produces, so
# "reached the elevation" is an assertion and no root command can run.
#
# Seams beyond the shared list:
#   7. exec sudo -> exit 97, at both plain call sites; the --words exec (the
#      one indented eight spaces, rewritten first) -> a `words-exec:` line
#      naming the directory and the argv, then exit 98, so the directory and
#      the rewritten repo path are assertable
#   8. verify_ancestry on the elevation target -> no-op. INSTALL_TARGET is
#      this stub, in the scratch dir, whose ancestry is nobody's root-owned tree;
#      the owner/mode check on the target ITSELF stays live (allowlist seam)
#   9. the no-tty refusal -> $PINNED_TEST_NOTTY, so both branches of a gate
#      are drivable from one stub
#  10. INSTALL_TARGET -> this very copy, so `elev == INSTALL_TARGET` holds and
#      the pre-sudo display block is reached. A second copy, $PREVIEW_UNINST,
#      bakes a target that does not exist instead, for the uninstalled-copy
#      question; the script reads no target from the environment, so a
#      different target is a different copy.
PREVIEW_SED=(
    -e 's/^        exec sudo -- "\$elev" "\$action" "\$@"$/        printf "words-exec:%s\\n" "$PWD" "$@"; exit 98/'
    -e 's/exec sudo -- "\$elev" "\$action" "\$@"/exit 97/'
    -e 's/verify_ancestry "\$elev" || exit 1/:/'
    -e 's/^  verify_ancestry "\$INSTALL_TARGET" || exit 1$/  :/'
    -e 's/if \[ ! -t 0 \]; then/if [ -n "${PINNED_TEST_NOTTY:-}" ]; then/'
)
PREVIEW="$FIX/pinned-preview"
PREVIEW_UNINST="$FIX/pinned-preview-uninstalled"
build_preview() { # copy target
  sed "${STUB_SED[@]}" "${PREVIEW_SED[@]}" \
      -e "s#^INSTALL_TARGET=/usr/local/sbin/pinned\$#INSTALL_TARGET='$2'#" \
      "$SRC" > "$1"
  chmod 755 "$1"

  if grep -q 'exec sudo -- ' "$1"; then
    bail "PREVIEW SED FAILED: an exec sudo survives in $1"
  fi
  if [ "$(grep -cxF "export PATH=$STUB_PATH" "$1")" != 1 ]; then
    bail "PREVIEW SED FAILED: the module's PATH line was not baked in $1"
  fi
  if [ "$(grep -c '^ *exit 97$' "$1")" != 2 ]; then
    bail "PREVIEW SED FAILED: sudo markers in $1"
  fi
  if [ "$(grep -c '; exit 98$' "$1")" != 1 ]; then
    bail "PREVIEW SED FAILED: the --words sudo marker in $1"
  fi
  if grep -q 'if false; then' "$1"; then
    bail "PREVIEW SED FAILED: the elevation gate was stubbed out in $1"
  fi
  if [ "$(grep -c 'PINNED_TEST_NOTTY' "$1")" != 1 ]; then
    bail "PREVIEW SED FAILED: no-tty seam in $1"
  fi
  if ! grep -q "^INSTALL_TARGET='$2'\$" "$1"; then
    bail "PREVIEW SED FAILED: the install target was not baked in $1"
  fi
}
build_preview "$PREVIEW" "$PREVIEW"
build_preview "$PREVIEW_UNINST" "$FIX/not-installed"

# The pure-function library: everything above the first action.
sed '/^# ---- setup ---/,$d' "$STUB" > "$LIB"

cat > "$PROBE" <<EOF
#!$HARNESS_BASH
# Call one internal pinned function by name. Args are captured BEFORE the
# source so the library's own positional-parameter handling cannot touch them.
set -euo pipefail
fn="\$1"; shift
args=("\$@")
# shellcheck disable=SC1090
. "$LIB" probe
"\$fn" \${args[@]+"\${args[@]}"}
EOF
chmod 755 "$PROBE"

# The same, with the repository in $repo open for reading as the orientation
# verbs open it: sgit has no repository of its own until a verb chooses one.
LIVE_PROBE="$FIX/live-probe"
sed 's/^\. ".*" probe$/&\nsgit_dir="$repo"/' "$PROBE" > "$LIVE_PROBE"
grep -q '^sgit_dir="\$repo"$' "$LIVE_PROBE" || bail "LIVE PROBE FAILED: no repository is chosen in it"
chmod 755 "$LIVE_PROBE"

mkdir -p "$SUB"

# --- drivers ----------------------------------------------------------------

run_pinned() { # verb args... -- stdin comes from \$ANS, output lands in \$OUT
  printf '%s' "$ANS" > "$FIX/stdin"
  RC=0
  "$STUB" "$@" <"$FIX/stdin" >"$OUT" 2>&1 || RC=$?
}
run_pinned_split() { # verb args... -- like run_pinned, but stderr stays in \$ERRF
  # `cat` is the one verb with a stdout CONTRACT ("nothing on stdout in any
  # failure case"), which a merged stream cannot test.
  printf '%s' "$ANS" > "$FIX/stdin"
  RC=0
  "$STUB" "$@" <"$FIX/stdin" >"$OUT" 2>"$ERRF" || RC=$?
}
run_preview() { # verb args... -- run_pinned against the PREVIEW stub
  # INSTALL_TARGET is baked to this very stub (seam 10), so the pre-sudo
  # display block is reached. $NOTTY drives the env seam; empty means "a tty".
  printf '%s' "$ANS" > "$FIX/stdin"
  RC=0
  PINNED_TEST_NOTTY="$NOTTY" \
    "$PREVIEW" "$@" <"$FIX/stdin" >"$OUT" 2>&1 || RC=$?
}
run_probe() { # fn args... -- stdout in \$POUT, stderr in \$ERRF
  RC=0
  POUT="$("$PROBE" "$@" 2>"$ERRF")" || RC=$?
}
run_live_probe() { # fn args... -- on the repository in $repo
  RC=0
  POUT="$("$LIVE_PROBE" "$@" 2>"$ERRF")" || RC=$?
}
run_probe_in() { # dir fn args...
  local d="$1"; shift
  RC=0
  POUT="$(cd "$d" && "$PROBE" "$@" 2>"$ERRF")" || RC=$?
}

slot_of()   { "$PROBE" slot_dir_for "$USERNAME" "$1"; }
# The on-disk spelling of a path, asked the way the script asks: with the
# PATH it pins (/usr/bin first), so readlink is the platform's. GNU coreutils'
# readlink -f (a Nix profile puts it first on many PATHs) keeps the spelling
# it was given on a case-insensitive volume, which reads every case-only
# rename as already repaired.
ondisk_path() { PATH=/usr/bin:/bin:/usr/sbin:/sbin readlink -f "$1"; }
digest_of() { shasum -a 256 "$1" | awk '{print $1}'; }

seed_state() { # path state-file content
  local d
  d="$(slot_of "$1")"
  mkdir -p "$d"
  printf '%s\n' "$3" > "$d/$2"
  chmod 640 "$d/$2"
}
seed_pin()       { seed_state "$1" pin.sha256 "$2  $1"; }
seed_rev()       { seed_state "$1" rev.git "$2  $1"; }
seed_tombstone() { seed_state "$1" tombstone "1970-01-01T00:00:00Z retired by $USERNAME"; }
# The hex field of a record (`<hex>  <path>` is the one grammar for both
# kinds); assertions about WHICH rev a slot holds read through this.
rev_in() { local l; IFS= read -r l <"$1" || l=""; printf '%s\n' "${l%%  *}"; }

slot_file_of() { # subject-path slot-file-name -> absolute path inside the slot
  printf '%s/%s\n' "$(slot_of "$1")" "$2"
}

seed_policy_user() { # policy-json -- the user tier, as a root ceremony would write it
  mkdir -p "$(dirname "$POLICY_USER")"
  printf '%s\n' "$1" > "$POLICY_USER"
  chmod 640 "$POLICY_USER"
}
seed_policy_machine() { # policy-json -- the optional machine tier
  mkdir -p "$(dirname "$PINNED_MACHINE_POLICY")"
  printf '%s\n' "$1" > "$PINNED_MACHINE_POLICY"
  chmod 644 "$PINNED_MACHINE_POLICY"
}

count_state() { # slot-dir -> how many of rev.* / pin.* / tombstone exist
  local d="$1" f n=0
  for f in "$d"/rev.* "$d"/pin.* "$d"/tombstone; do
    if [ -e "$f" ]; then n=$((n + 1)); fi
  done
  printf '%s\n' "$n"
}

# ---------------------------------------------------------------------------
say "S1: canon_path"
# ---------------------------------------------------------------------------
printf 'real\n' > "$SUB/real.txt"
ln -s real.txt "$SUB/link.txt"
mkdir -p "$SUB/realdir"
ln -s realdir "$SUB/linkdir"

run_probe canon_path "$SUB/link.txt"
assert_exit "$RC" 0 "existing symlink: exit 0"
assert_eq "$POUT" "$SUB/real.txt" "existing symlink resolves to its target"

run_probe canon_path "$SUB/absent.txt"
assert_exit "$RC" 0 "absent file with existing parent: exit 0"
assert_eq "$POUT" "$SUB/absent.txt" "absent file keeps its literal tail"

run_probe canon_path "$SUB/gone/absent.txt"
assert_exit "$RC" 0 "absent file with MISSING parent: exit 0 (regression)"
assert_eq "$POUT" "$SUB/gone/absent.txt" "missing parent resolves via nearest ancestor"

run_probe canon_path "$SUB/a/b/c/d/e"
assert_exit "$RC" 0 "five missing components: exit 0"
assert_eq "$POUT" "$SUB/a/b/c/d/e" "five missing components resolve literally"

run_probe canon_path "$SUB/linkdir/absent"
assert_exit "$RC" 0 "symlinked existing ancestor: exit 0"
assert_eq "$POUT" "$SUB/realdir/absent" "symlinked ancestor resolves, tail stays literal"

run_probe canon_path "$SUB/gone/../x"
assert_exit "$RC" 1 "'..' below a missing directory refuses"
assert_contains "$ERRF" ".. below a missing directory" "refusal names the reason"

run_probe_in "$SUB" canon_path real.txt
assert_exit "$RC" 0 "relative existing path: exit 0"
assert_eq "$POUT" "$SUB/real.txt" "relative existing path becomes absolute"

run_probe_in "$SUB" canon_path nowhere/rel.txt
assert_exit "$RC" 0 "relative missing path: exit 0"
assert_eq "$POUT" "$SUB/nowhere/rel.txt" "relative missing path becomes absolute"

# ---------------------------------------------------------------------------
say "S2: encode / decode"
# ---------------------------------------------------------------------------
# decode answers in a variable; the `x` keeps a newline the path ends in.
decoded() { ENC="$1" "$PROBE" eval 'decode "$ENC"; printf "%sx" "$DECODED"'; }
rt() { # path label -- round-trip identity plus the slot-name charset
  local enc dec
  enc="$("$PROBE" encode "$1")"
  dec="$(decoded "$enc")"
  dec="${dec%x}"
  assert_eq "$dec" "$1" "round-trip: $2"
  case "$enc" in
    *[!A-Za-z0-9._%-]*) fail "charset: $2" "encoded '$enc' has an out-of-set byte" ;;
    *)                  ok   "charset: $2" ;;
  esac
}

NFC=$'/tmp/caf\xc3\xa9/settings.json'        # e-acute as one code point
NFD=$'/tmp/cafe\xcc\x81/settings.json'       # e + combining acute

rt "/Users/jooize/Projects/pinned"                        "plain path"
rt "/Library/Application Support/Claude/managed.json"     "spaces"
rt "/tmp/proj[1]/*.conf?"                                 "glob metacharacters"
rt '/tmp/$(id -un)/`whoami`/x'                            "command substitution chars"
rt "/tmp/it's \"quoted\"/x"                               "quotes"
rt "$NFC"                                                 "UTF-8 NFC"
rt "$NFD"                                                 "UTF-8 NFD"
rt "/tmp/100%/%2F/%zz/%"                                  "literal percent signs"
# Every byte a path can hold but the newline (awk reads lines, so encode
# never saw one), once as the C locale reads it and once as UTF-8 does,
# where the high bytes are an invalid sequence.
ALLB="/" ALLN=1
while [ "$ALLN" -le 255 ]; do
  if [ "$ALLN" -ne 10 ]; then
    printf -v ALLO '%03o' "$ALLN"
    printf -v ALLC "\\$ALLO"
    ALLB="$ALLB$ALLC"
  fi
  ALLN=$((ALLN + 1))
done
rt "$ALLB"                                                "every byte"
ALLE="$("$PROBE" encode "$ALLB")"
ALLU="$(LC_ALL=en_US.UTF-8 ENC="$ALLE" "$PROBE" eval 'decode "$ENC"; printf "%s" "$DECODED"' | od -An -tx1)"
assert_eq "$ALLU" "$(printf '%s' "$ALLB" | od -An -tx1)" "every byte decodes the same under a UTF-8 locale"

assert_eq "$(decoded '%2Ftmp%2fx%C3%a9')" $'/tmp/x\xc3\xa9x' "decode reads either case of hex digit"
assert_eq "$(decoded '%2Ftmp%2Fa%4%zz%')" '/tmp/a%4%zz%x' "a % without two hex digits stays as it is"
assert_eq "$(decoded '%2Ftmp%2Fa%0A')" $'/tmp/a\nx' "a newline the path ends in survives"
assert_eq "$(ENC=%2Ftmp%2Fa "$PROBE" eval 'PATH=/nonexistent; decode "$ENC"; printf "%s" "$DECODED"')" "/tmp/a" \
          "decode starts no program (list decodes every slot on the machine)"

assert_eq "$("$PROBE" encode "/Users/jooize/Projects/pinned")" \
          "%2FUsers%2Fjooize%2FProjects%2Fpinned" \
          "backward compat: pre-existing slot name is byte-identical"
# show_slot: printable-byte escapes dim, control-byte escapes (%00-%1F, %7F)
# red, the rest of the path untouched; plain when the colors are empty.
assert_eq "$("$PROBE" eval 'C_DIM="<D>" C_OFF="<O>" C_RED="<R>"; show_slot "/s/%2FUsers%1Bx%7Fy%C3%A4z%25w%00v%7Eu"')" \
          "/s/<D>%2F<O>Users<R>%1B<O>x<R>%7F<O>y<D>%C3<O><D>%A4<O>z<D>%25<O>w<R>%00<O>v<D>%7E<O>u" \
          "show_slot: printable escapes dim, control escapes red, each wrapped once"
assert_eq "$("$PROBE" show_slot "/s/%2FUsers%1B")" "/s/%2FUsers%1B" \
          "show_slot: off a tty the slot prints byte for byte"
assert_eq "$("$PROBE" encode "$NFC")" "%2Ftmp%2Fcaf%C3%A9%2Fsettings.json" \
          "NFC encodes its own bytes"
if [ "$("$PROBE" encode "$NFC")" = "$("$PROBE" encode "$NFD")" ]; then
  fail "NFC and NFD must encode to DISTINCT slot names (no normalization)"
else
  ok "NFC and NFD encode to distinct slot names (no normalization)"
fi

# ---------------------------------------------------------------------------
say "S3: verify exit contract"
# ---------------------------------------------------------------------------
mkdir -p "$SUB/v"
printf 'pinned content\n' > "$SUB/v/match.txt"
seed_pin "$SUB/v/match.txt" "$(digest_of "$SUB/v/match.txt")"
run_pinned verify "$SUB/v/match.txt"
assert_exit "$RC" 0 "pin matches -> 0"
assert_contains "$OUT" "verified" "success names the verdict"

printf 'emitted bytes\n' > "$SUB/v/emit.txt"
seed_pin "$SUB/v/emit.txt" "$(digest_of "$SUB/v/emit.txt")"
run_pinned verify --emit "$SUB/v/emit.txt"
assert_exit "$RC" 0 "verify --emit on a match -> 0"
assert_eq "$(cat "$OUT")" "emitted bytes" "--emit prints the verified bytes"

seed_tombstone "$SUB/v/retired.txt"
run_pinned verify "$SUB/v/retired.txt"
assert_exit "$RC" 0 "tombstoned AND absent -> 0"

run_pinned verify "$SUB/v/unknown.txt"
assert_exit "$RC" 10 "no slot -> 10"
assert_contains "$OUT" "no slot" "10 names the state"

printf 'drifted\n' > "$SUB/v/drift.txt"
seed_pin "$SUB/v/drift.txt" "$(digest_of "$SUB/v/drift.txt")"
printf 'drifted differently\n' > "$SUB/v/drift.txt"
run_pinned verify "$SUB/v/drift.txt"
assert_exit "$RC" 11 "content mismatch -> 11"
assert_contains "$OUT" "does not match its approved record" "11 names the mismatch"

printf 'here for now\n' > "$SUB/v/vanish.txt"
seed_pin "$SUB/v/vanish.txt" "$(digest_of "$SUB/v/vanish.txt")"
rm -f "$SUB/v/vanish.txt"
run_pinned verify "$SUB/v/vanish.txt"
assert_exit "$RC" 20 "pinned but missing -> 20"
assert_contains "$OUT" "pinned but missing" "20 names the absence"

# A path this process cannot stat is not gone. A mode-000 parent stands in
# for a sandbox that denies file-read-metadata: both make `[ -e ]` false for
# a file that exists, and only stat's errno tells the two apart.
if [ "$(id -u)" -ne 0 ]; then
  mkdir -p "$SUB/v/hidden"
  printf 'present but unseen\n' > "$SUB/v/hidden/pin.txt"
  seed_pin "$SUB/v/hidden/pin.txt" "$(digest_of "$SUB/v/hidden/pin.txt")"
  printf 'retired but back\n' > "$SUB/v/hidden/risen.txt"
  seed_tombstone "$SUB/v/hidden/risen.txt"
  chmod 000 "$SUB/v/hidden"
  run_pinned verify "$SUB/v/hidden/pin.txt"
  assert_exit "$RC" 1 "an unstattable pinned file -> 1, not 20"
  assert_contains "$OUT" "cannot tell whether" "and the error says the existence is unknown"
  assert_missing "$OUT" "pinned but missing" "it never claims the file is missing"
  run_pinned verify "$SUB/v/hidden/risen.txt"
  assert_exit "$RC" 1 "an unstattable tombstoned path -> 1, not a pass"
  run_pinned list --under "$SUB/v/hidden"
  assert_contains "$OUT" "    ✗ broken  pin.txt" "list reads an unstattable file as broken, padded to that word alone"
  assert_eq "$(next_line "$OUT" "    ✗ broken  pin.txt")" "              cannot read" \
    "and says why on the line under it: cannot read"
  assert_missing "$OUT" "∅ gone" "and never as gone"
  run_pinned tombstone "$SUB/v/hidden/pin.txt"
  assert_exit "$RC" 1 "tombstone refuses a path it cannot stat"
  assert_contains "$OUT" "cannot tell whether" "and names the reason"
  chmod 755 "$SUB/v/hidden"
  rm -f "$SUB/v/hidden/risen.txt"
else
  skip "unstattable path cases" "root stats through a mode-000 directory"
fi

printf 'back from the dead\n' > "$SUB/v/risen.txt"
seed_tombstone "$SUB/v/risen.txt"
run_pinned verify "$SUB/v/risen.txt"
assert_exit "$RC" 13 "tombstoned but present -> 13"
assert_contains "$OUT" "retired content resurrected" "13 names the resurrection"

printf 'loose modes\n' > "$SUB/v/loose.txt"
seed_pin "$SUB/v/loose.txt" "$(digest_of "$SUB/v/loose.txt")"
chmod 664 "$SUB/v/loose.txt"
run_pinned verify "$SUB/v/loose.txt"
assert_exit "$RC" 30 "group-writable subject -> 30"
assert_contains "$OUT" "group/other-writable" "30 names the invariant"
chmod 644 "$SUB/v/loose.txt"
run_pinned verify "$SUB/v/loose.txt"
assert_exit "$RC" 0 "remediated mode verifies again"

run_pinned verify "$SUB/v/never/existed/at/all.txt"
assert_exit "$RC" 10 "absent path under a MISSING parent, no slot -> 10 (launch regression)"
assert_contains "$OUT" "no slot" "the missing-parent case still reaches the slot verdict"

# ---------------------------------------------------------------------------
say "S3a: owner and mode, and the walk up to /"
# ---------------------------------------------------------------------------
mkdir -p "$SUB/om/mid/leaf"
printf 'x\n' > "$SUB/om/mid/leaf/f"
chmod 640 "$SUB/om/mid/leaf/f"
run_probe eval "read_owner_mode '$SUB/om/mid/leaf/f'; printf '%s|%s' \"\${OM_OWNER%%:*}\" \"\$OM_MODE\""
assert_eq "$POUT" "$USERNAME|640" "one read gives the owner and the mode"
run_probe eval 'stat_owner_mode() { echo "root:Domain Users 755"; }; read_owner_mode /x; printf "%s|%s" "$OM_OWNER" "$OM_MODE"'
assert_eq "$POUT" "root:Domain Users|755" "a group name with a space is not read as the mode"
run_probe eval 'OM_OWNER=root:wheel OM_MODE=755; verify_root_owned_path /nonexistent/x'
assert_exit "$RC" 1 "a path stat cannot read is refused, never judged by the previous answer"
run_probe eval 'OM_OWNER=root:wheel OM_MODE=640; verify_record_file /nonexistent/x'
assert_exit "$RC" 1 "and so is a record"
run_probe eval 'verify_root_owned_path() { printf "%s|" "$1"; }; verify_ancestry "/a/b c/d/e"'
assert_eq "$POUT" "/a/b c/d|/a/b c|/a|" "the walk checks every directory above the path, nearest first"
run_probe eval 'verify_root_owned_path() { [ "$1" != /a/b ]; }; verify_ancestry /a/b/c/d'
assert_exit "$RC" 1 "one refused directory in the middle refuses the walk"
run_probe eval 'verify_root_owned_path() { :; }; verify_ancestry a/b'
assert_exit "$RC" 1 "a relative path is refused, not walked"
assert_contains "$ERRF" "not an absolute path" "and the refusal says why"

# ---------------------------------------------------------------------------
say "S3b: owner_admitted (the owner half of the exit-30 invariant)"
# ---------------------------------------------------------------------------
# The half S3 cannot reach through a file: every fixture is owned by the
# harness user, who IS the tier, so the check passes before it decides
# anything, and giving a subject a third owner needs root. As a named
# predicate it is drivable directly, through the PROBE like canon_path.
#
# The root-only list is set the way the NIX MODULE sets it -- by rewriting the
# constant's assignment line in a copy of the library, anchored like every
# other harness sed -- so each case also proves that line is still rewritable.
# Nothing needs restoring afterwards: each call is its own process reading its
# own copy, and $LIB (which every other probe case sources) is never touched.
OWNLIB="$FIX/owners-lib.bash"
cat > "$FIX/owners-probe" <<EOF
#!$HARNESS_BASH
set -euo pipefail
fn="\$1"; shift
args=("\$@")
# shellcheck disable=SC1090
. "$OWNLIB" probe
"\$fn" \${args[@]+"\${args[@]}"}
EOF
chmod 755 "$FIX/owners-probe"

run_probe_owners() { # <root-only list> <owner> <tier>
  sed "s#^PINNED_ROOT_ONLY_OWNERS=\$#PINNED_ROOT_ONLY_OWNERS='$1'#" "$LIB" > "$OWNLIB"
  grep -q "^PINNED_ROOT_ONLY_OWNERS='$1'\$" "$OWNLIB" || {
    bail "OWNERS SED FAILED: the list [$1] did not land in the library copy"
  }
  RC=0
  "$FIX/owners-probe" owner_admitted "$2" "$3" 2>"$ERRF" || RC=$?
}
assert_admits()  { run_probe_owners "$1" "$2" "$3"; assert_exit "$RC" 0 "$4"; }
assert_refuses() { run_probe_owners "$1" "$2" "$3"; assert_exit "$RC" 1 "$4"; }

# The two the invariant has always admitted, with no list in play.
assert_admits  '' alice alice \
  "empty list: the tier user is admitted"
assert_admits  '' root  alice \
  "empty list: root is admitted"
# ...and the manual install's honest answer: nothing told it the account exists.
assert_refuses '' _alice-lock alice \
  "empty list: a lock-owned file is refused (the manual-install answer)"

assert_admits  '_alice-lock' _alice-lock alice \
  "a declared root-only owner is admitted"
assert_refuses '_alice-lock' _alice-loc  alice \
  "a trailing partial of a declared owner is refused (_alice-loc vs _alice-lock)"
assert_refuses '_alice-lock' alice-lock  alice \
  "a leading partial of a declared owner is refused (alice-lock vs _alice-lock)"
assert_admits  '_alice-lock _bob-lock' _bob-lock alice \
  "the second word of a multi-entry list is admitted"
assert_refuses '_alice-lock' mallory alice \
  "an account on no list is refused"

# An unreadable owner is a refusal, not a match. The empty candidate is the
# one that would slip through a naive padded-substring test: " " does occur
# inside "  ", so both these cases would PASS without the non-empty guard.
assert_refuses '_alice-lock' '' alice \
  "an empty owner (stat failed) is refused with a list present"
assert_refuses '' '' alice \
  "an empty owner (stat failed) is refused with no list"

# The call site: a correct predicate is worth nothing if do_verify stops
# consulting it. A probe cannot reach do_verify (it wants a slot tree and a
# real subject), so the wiring is asserted in the source.
if grep -q '^    if ! owner_admitted "\$o" "\$tier"; then$' "$SRC"; then
  ok "do_verify reaches the invariant through owner_admitted"
else
  fail "do_verify reaches the invariant through owner_admitted (call site moved or changed shape)"
fi

# ---------------------------------------------------------------------------
say "S4: review --file ceremony"
# ---------------------------------------------------------------------------
mkdir -p "$SUB/a"
printf 'first ever\n' > "$SUB/a/first.txt"
FIRST_SLOT="$(slot_of "$SUB/a/first.txt")"
assert_absent "$FIRST_SLOT" "precondition: no slot dir before the first approval"
ANS='
y
'
run_pinned review --file "$SUB/a/first.txt"
assert_exit "$RC" 0 "first-ever approval of an unpinned path succeeds (regression)"
assert_contains "$OUT" "first approval" "ceremony announces the first approval"
assert_contains "$OUT" "✓ approved: sha256 $(shasum -a 256 "$SUB/a/first.txt" | cut -c1-10) of $SUB/a/first.txt" \
  "ceremony confirms what it approved: algorithm, short digest, then the file"
assert_missing "$OUT" "/pin.sha256" "and not the slot's storage path"
assert_file "$FIRST_SLOT/pin.sha256" "record file exists"
assert_eq "$(cat "$FIRST_SLOT/pin.sha256")" \
          "$(digest_of "$SUB/a/first.txt")  $SUB/a/first.txt" \
          "record is '<digest>  <path>'"
assert_eq "$(count_state "$FIRST_SLOT")" 1 "slot holds exactly one state file"
# CUSTODY IS OPT-IN. A plain ceremony records a digest and keeps no witness:
# the slot discloses one hash and nothing about the file's content.
assert_absent "$FIRST_SLOT/approved" "a plain review keeps no stored copy"
assert_missing "$OUT" "approved copy kept" "and does not claim to have written one"
assert_contains "$OUT" "custody:" "the ceremony states custody in both directions"
assert_contains "$OUT" "No copy is kept at rest" "and says what 'none' means before the confirm"
run_pinned verify "$SUB/a/first.txt"
assert_exit "$RC" 0 "the approved file verifies"

ANS=""
run_pinned review --file "$SUB/a/first.txt"
assert_exit "$RC" 0 "re-approving identical bytes needs no answer"
assert_contains "$OUT" "already approved" "re-approval short-circuits"

# ADDING custody is a disclosure decision, so the human confirms it: identical
# bytes stop being a no-op the moment --store changes the custody state.
ANS='y
'
run_pinned review --file "$SUB/a/first.txt" --store
assert_exit "$RC" 0 "adding --store to a copy-less slot runs"
assert_missing "$OUT" "already approved" "adding custody defeats the no-op short-circuit"
assert_contains "$OUT" "custody:    none → kept in the slot" "the custody line names the change and its direction"
assert_missing "$OUT" "note:" "and no note repeats it"
assert_contains "$OUT" "A copy of these bytes is kept beside" \
                "a changing disposition gets the full explanation"
assert_missing "$OUT" "in every lane" "which no longer talks about lanes"
assert_line "$OUT" "✓ approved copy kept" "a success line says the copy was kept, without a storage path"
assert_file "$FIRST_SLOT/approved" "--store writes the witness"
assert_eq "$(digest_of "$FIRST_SLOT/approved")" "$(digest_of "$SUB/a/first.txt")" \
          "the witness is byte-for-byte the approved file"
assert_eq "$(digest_of "$FIRST_SLOT/approved")" "$(awk '{print $1}' "$FIRST_SLOT/pin.sha256")" \
          "the witness re-hashes to the pin beside it"
assert_eq "$(count_state "$FIRST_SLOT")" 1 "the witness is an annotation: no part of the one-state rule"

# The no-op condition is identical bytes AND identical declaration AND
# identical custody -- all three, so this one short-circuits again.
ANS=""
run_pinned review --file "$SUB/a/first.txt" --store
assert_exit "$RC" 0 "identical bytes with unchanged custody need no answer"
assert_contains "$OUT" "already approved" "unchanged custody keeps the short-circuit"

# THE RESTATEMENT FLOOR: leaving --store off a review of a slot that keeps a
# copy no longer drops it. The review refuses before anything is shown, names
# both ways to state custody, and leaves the slot as it was.
ANS=""
run_pinned review --file "$SUB/a/first.txt"
assert_exit "$RC" 1 "a review that leaves kept custody unstated is refused"
assert_contains "$OUT" "would drop what a slot keeps today" "the refusal says what would have been lost"
assert_contains "$OUT" "keep: --store" "it names the flag that keeps the copy"
assert_contains "$OUT" "drop: --no-store" "and the flag that drops it on purpose"
assert_contains "$OUT" "nothing recorded" "and that nothing changed"
assert_missing "$OUT" "approve $SUB/a/first.txt?" "no y/N is asked for a refused review"
assert_file "$FIRST_SLOT/approved" "the refused review leaves the stored copy in place"
run_pinned review --file "$SUB/a/first.txt" --store --no-store
assert_exit "$RC" 1 "--store with --no-store is refused"
assert_contains "$OUT" "give one" "the refusal asks for one of them"

# Dropping it is equally a decision, and equally loud -- stated before the
# confirm and again in the result.
ANS='y
'
run_pinned review --file "$SUB/a/first.txt" --no-store
assert_exit "$RC" 0 "re-approving a custody slot with --no-store runs"
assert_missing "$OUT" "already approved" "dropping custody defeats the no-op short-circuit"
assert_contains "$OUT" "custody:    kept in the slot → none" "the custody line says the copy is going"
assert_contains "$OUT" "was dropped" "the result line says it went"
assert_absent "$FIRST_SLOT/approved" "a plain re-approve drops the stored copy"

# What custody holds is always what the LAST ceremony displayed.
printf 'second draft\n' > "$SUB/a/first.txt"
ANS='
y
'
run_pinned review --file "$SUB/a/first.txt" --store
assert_exit "$RC" 0 "re-approving changed bytes with --store succeeds"
assert_eq "$(digest_of "$FIRST_SLOT/approved")" "$(digest_of "$SUB/a/first.txt")" \
          "the witness is the newly approved bytes"
printf 'third draft\n' > "$SUB/a/first.txt"
ANS='
y
'
run_pinned review --file "$SUB/a/first.txt" --store
assert_exit "$RC" 0 "re-approving again with --store succeeds"
assert_missing "$OUT" " → " "unchanged custody draws no change"
# STATING custody is one line; EXPLAINING it is a paragraph spent only where
# the ceremony is deciding custody rather than restating it. Here the slot
# already held a copy and --store keeps it: the one-liner, nothing more.
assert_contains "$OUT" "custody:    kept in the slot" "custody is restated on one line"
assert_missing "$OUT" "A copy of these bytes is kept beside" \
               "an unchanged disposition spends no paragraph on it"
assert_eq "$(digest_of "$FIRST_SLOT/approved")" "$(awk '{print $1}' "$FIRST_SLOT/pin.sha256")" \
          "the refreshed witness re-hashes to the new pin"

# A stored witness that does not re-hash is incoherent state, and the ceremony
# is what verify tells you to run -- so it must not short-circuit away.
printf 'tampered\n' > "$FIRST_SLOT/approved"
chmod 600 "$FIRST_SLOT/approved"
ANS='y
'
run_pinned review --file "$SUB/a/first.txt" --store
assert_exit "$RC" 0 "re-approving over an incoherent witness runs"
assert_missing "$OUT" "already approved" "a witness that does not re-hash defeats the short-circuit"
assert_contains "$OUT" "mismatched copy → kept in the slot" "the custody line names the repair"
assert_eq "$(digest_of "$FIRST_SLOT/approved")" "$(awk '{print $1}' "$FIRST_SLOT/pin.sha256")" \
          "and the ceremony replaces it"

printf 'reinstate me\n' > "$SUB/a/reinstated.txt"
seed_tombstone "$SUB/a/reinstated.txt"
REIN_SLOT="$(slot_of "$SUB/a/reinstated.txt")"
ANS='
y
'
run_pinned review --file "$SUB/a/reinstated.txt"
assert_exit "$RC" 0 "approving over a tombstone succeeds"
assert_contains "$OUT" "approving reinstates this path" "ceremony warns it reinstates"
# VERDICT POSITION, file ceremony: the note is the ceremony's judgment, so it
# prints below the content's closing rule, directly above the question --
# never above the file's own bytes.
assert_before "$OUT" "reinstate me" "--- end of file: 1 line ---" "the content closes with its rule"
assert_before "$OUT" "--- end of file: 1 line ---" "approving reinstates this path" "the note prints below the closing rule"
assert_before "$OUT" "approving reinstates this path" "approve " "and above the question"
assert_contains "$OUT" "note:       approving reinstates this path, which a tombstone retired: 1970-01-01T00:00:00Z retired by $USERNAME" \
  "the note ends on the tombstone it is about"
# The section marker holds no value: the path is on the file: row.
assert_contains "$OUT" "--- exactly the bytes being approved ---" "the content marker holds no value"
assert_absent "$REIN_SLOT/tombstone" "tombstone is gone after reinstatement"
assert_eq "$(count_state "$REIN_SLOT")" 1 "reinstated slot holds exactly one state file"

printf 'not this time\n' > "$SUB/a/declined.txt"
DECL_SLOT="$(slot_of "$SUB/a/declined.txt")"
ANS='
n
'
run_pinned review --file "$SUB/a/declined.txt"
assert_exit "$RC" 0 "declining exits 0"
assert_contains "$OUT" "declined; record unchanged" "decline is reported"
assert_eq "$(count_state "$DECL_SLOT")" 0 "declining records nothing"

# `n` at the file's gate declines without opening the display at all:
# record unchanged, counted as declined, and the frozen bytes are never
# presented as reviewable.
printf 'unseen\n' > "$SUB/a/skipped.txt"
SKIP_SLOT="$(slot_of "$SUB/a/skipped.txt")"
ANS='n
'
run_pinned review --file "$SUB/a/skipped.txt"
assert_exit "$RC" 0 "a gate skip exits 0 like a decline"
assert_contains "$OUT" "n skip" "the gate line offers the skip"
assert_contains "$OUT" "skipped; record unchanged" "the skip names its outcome"
assert_eq "$(count_state "$SKIP_SLOT")" 0 "a gate skip records nothing"
assert_missing "$OUT" "exactly the bytes being approved" "the display never opened"

# End of input is a skip, not consent. A closed tty answers nothing, so the
# gate fails closed exactly as `n` does: same line, same logging, same count.
printf 'unseen\n' > "$SUB/a/gate-eof.txt"
EOFG_SLOT="$(slot_of "$SUB/a/gate-eof.txt")"
ANS=""
run_pinned review --file "$SUB/a/gate-eof.txt"
assert_exit "$RC" 0 "EOF at the gate exits 0 like a skip"
assert_contains "$OUT" "skipped; record unchanged" "EOF takes the skip's own line"
assert_eq "$(count_state "$EOFG_SLOT")" 0 "EOF records nothing"
assert_missing "$OUT" "exactly the bytes being approved" "the display never opened"

# Anything that is not an answer is NOT ACTED ON: the gate asks again, so a
# typo can never open (or skip) anything. What was typed is NOT echoed back --
# the terminal already showed it, and a pasted control sequence printed raw
# could rewrite the very gate line the human is about to answer -- so the
# long answer below must appear NOWHERE in the output.
#
# `s` is in that set now: no letter means "skip" any more, so a bare `s`
# is garbage like any other and the gate asks again rather than declining.
printf 'seen\n' > "$SUB/a/gate-retry.txt"
RETRYG_SLOT="$(slot_of "$SUB/a/gate-retry.txt")"
ANS='x
s
abcdefghijklmnopqrstuvwxyz0123
y
y
'
run_pinned review --file "$SUB/a/gate-retry.txt"
assert_exit "$RC" 0 "a gate that was re-asked still records once answered"
assert_missing "$OUT" 'not an answer;' \
  "the yellow line lists no keys: the reprinted gate line names them"
assert_eq "$(grep -o 'not an answer' "$OUT" | wc -l | tr -d ' ')" 3 \
  "each of the three unknown answers re-asks, a bare s included"
assert_eq "$(grep -o '; Enter open' "$OUT" | wc -l | tr -d ' ')" 4 \
  "each re-ask prints the gate line again, so the answer sits beside its keys"
assert_missing "$OUT" 'abcdefghijklmnopqrst' \
  "typed input is never echoed back, so a pasted escape cannot rewrite the gate"
assert_eq "$(count_state "$RETRYG_SLOT")" 1 "y opens the gate and y records at the confirm"

# --- the gates before each pager --------------------------------------------
# Nothing full-screen arrives unannounced: each file's pager sits behind a
# gate naming WHAT opens and how big it is (which is why every ceremony above
# feeds a blank line before its y/N), and a batch says which item you are on.
mkdir -p "$SUB/a/gate"
printf 'g1\ng2\ng3\n' > "$SUB/a/gate/one.txt"
printf 'g1\ng2\ng3\n' > "$SUB/a/gate/two.txt"
ANS='
y

y
'
run_pinned review --file "$SUB/a/gate/one.txt" --file "$SUB/a/gate/two.txt"
assert_exit "$RC" 0 "a two-file ceremony records both"
assert_contains "$OUT" "[1/2]" "the batch counter names the item under ceremony"
assert_contains "$OUT" "[2/2]" "and moves on with the batch"
assert_contains "$OUT" "change:     3 lines" \
                "a first approval's gate names the size of what it opens, on a row above it"
assert_eq "$(lines_before "$OUT" "review this file;" 1)" "change:     3 lines|" \
  "the file gate stands under its change: row"
assert_eq "$(grep -c "^file:" "$OUT")" 4 \
  "each file: row repeats once, over its file only (two files, two rows each)"
assert_contains "$OUT" "review this file; Enter open · n skip" \
  "and names its object by the identity row's label, holding no path"

printf 'lonely\n' > "$SUB/a/gate/solo.txt"
ANS='
y
'
run_pinned review --file "$SUB/a/gate/solo.txt"
assert_exit "$RC" 0 "a single-file ceremony records"
assert_contains "$OUT" "change:     1 line" "the singular change row reads as one"
assert_contains "$OUT" "--- end of file: 1 line ---" "the paged file leaves a closing rule, singular"
assert_missing "$OUT" "[1/1]" "one --file is not a batch: no counter"

# A VERIFIED baseline turns the pager into a diff, and the gate states the
# diff's magnitude instead of the whole file's length.
cp "$SUB/a/gate/solo.txt" "$FIX/solo-baseline.txt"
printf 'lonely\nno more\n' > "$SUB/a/gate/solo.txt"
ANS='
y
'
run_pinned review --file "$SUB/a/gate/solo.txt" --baseline "$FIX/solo-baseline.txt"
assert_exit "$RC" 0 "a baseline-diff ceremony records"
assert_contains "$OUT" "change:     +1 -0" "the gate states the diff's magnitude"
assert_eq "$(lines_before "$OUT" "review this change;" 1)" "change:     +1 -0|" \
  "the diff gate stands under its change: row"
assert_eq "$(grep -c "^file:" "$OUT")" 2 "the file: row repeats once, over the diff only"
assert_contains "$OUT" "review this change; Enter open · n skip" \
  "and names its object by the row's label, holding no path"
assert_eq "$(lines_before "$OUT" "approve this file?" 2)" \
  "file:       $SUB/a/gate/solo.txt|sha256:     $(digest_of "$SUB/a/gate/solo.txt")|" \
  "the question stands under the path and the digest it records"
assert_contains "$OUT" "approve this file? [y/N]" "and names its object with a noun"
assert_contains "$OUT" "diff vs the approved baseline" "and the pager is that diff"
assert_contains "$OUT" "--- approved: " "the diff header names the baseline side by role"
assert_contains "$OUT" "+++ candidate: " "and the candidate side by role"
assert_contains "$OUT" "--- end of diff: +1 -0 ---" "the paged diff leaves a closing rule with the gate's magnitude"

# --- the witness order ------------------------------------------------------
# The diff's other side is chosen in verify's order: the slot's own copy
# first, then the file's --baseline, then the ceremony's --baseline-store
# entry at <dir>/<slot-name>/<prior digest>. Each is used only if it
# re-hashes to the prior record.
mkdir -p "$SUB/a/witness"
# (a) custody: a --store slot diffs against its own copy, no --baseline given.
printf 'w1\nw2\n' > "$SUB/a/witness/held.txt"
ANS='
y
'
run_pinned review --file "$SUB/a/witness/held.txt" --store
assert_exit "$RC" 0 "fixture: held.txt approved with custody"
printf 'w1\nw2\nw3\n' > "$SUB/a/witness/held.txt"
ANS='
y
'
run_pinned review --file "$SUB/a/witness/held.txt" --store
assert_exit "$RC" 0 "a custody slot re-approves with no --baseline"
assert_contains "$OUT" "diff vs the approved baseline" "and diffs against its own stored copy"
assert_contains "$OUT" "change:     +1 -0" "at the right magnitude"
# (b) --baseline-store: a copy-less slot finds its witness by slot name + digest.
STORED="$SUB/a/witness/stored.txt"
printf 's1\ns2\n' > "$STORED"
ANS='
y
'
run_pinned review --file "$STORED"
assert_exit "$RC" 0 "fixture: stored.txt approved without custody"
WSTORE="$FIX/witness-store"
WENTRY="$WSTORE/$("$PROBE" encode "$STORED")"
mkdir -p "$WENTRY"
cp "$STORED" "$WENTRY/$(digest_of "$STORED")"
printf 's1\ns2\ns3\n' > "$STORED"
ANS='
y
'
run_pinned review --baseline-store "$WSTORE" --file "$STORED"
assert_exit "$RC" 0 "a --baseline-store ceremony records"
assert_contains "$OUT" "diff vs the approved baseline" "the store entry is the diff's other side"
assert_contains "$OUT" "change:     +1 -0" "at the right magnitude"
# (c) a store with no entry for this slot shows the full file, with no note:
# nothing was offered, so nothing failed.
printf 's1\ns2\ns3\ns4\n' > "$STORED"
ANS='
y
'
run_pinned review --baseline-store "$FIX/empty-store" --file "$STORED"
assert_exit "$RC" 0 "an empty store still records"
assert_contains "$OUT" "change:     4 lines" "and the whole file is what opens"
assert_missing "$OUT" "does not re-hash" "with no claim that a witness failed"
# (d) a store entry that does not re-hash is refused: full file, and the note.
printf 'forged\n' > "$WENTRY/$(digest_of "$STORED")"
printf 's1\ns2\ns3\ns4\ns5\n' > "$STORED"
ANS='
y
'
run_pinned review --baseline-store "$WSTORE" --file "$STORED"
assert_exit "$RC" 0 "a forged store entry still records"
assert_contains "$OUT" "does not re-hash to the approved record" "the note says the witness failed"
assert_contains "$OUT" "change:     5 lines" "and the whole file is what opens"
assert_before "$OUT" "--- end of file: 5 lines ---" "does not re-hash to the approved record" \
  "the witness note prints below the content, above the question"
assert_eq "$(lines_before "$OUT" "approve this file?" 3)" \
  "file:       $STORED|sha256:     $(digest_of "$STORED")|note:       the baseline does not re-hash to the approved record, so the full file was shown|" \
  "the note sits between the rows and the question"
# (e) outside the --file ceremony the flag is refused, like --store.
run_pinned review "$SUB" --baseline-store "$WSTORE"
assert_exit "$RC" 1 "--baseline-store outside the --file ceremony is refused"
assert_contains "$OUT" "--baseline-store applies to the --file ceremony only" "the refusal names the ceremony"

# --- the keys summary above a JSON baseline diff ----------------------------
# One line naming WHICH keys changed, computed from whole-document
# flattenings of the two frozen buffers (json_keys_changed) -- a summary,
# never a per-hunk claim -- and failing safe to NO line on non-JSON content,
# malformed JSON, or a missing jq.
assert_missing "$OUT" "keys:" "a non-JSON baseline diff carries no keys line"
printf '{"a":1}\n' > "$FIX/kc-old.json"
printf '{"a":2}\n' > "$FIX/kc-new.json"
if command -v jq >/dev/null 2>&1; then
  run_probe json_keys_changed "$FIX/kc-old.json" "$FIX/kc-new.json"
  assert_exit "$RC" 0 "json_keys_changed answers 0 for two JSON documents"
  assert_eq "$POUT" "$(printf '1\t1\ta')" \
            "a key changed on both sides is one row carrying both counts"
  # A key is a string from parse to row, never a text line on the way: a CR
  # inside one stays inside its one row with its own counts, its neighbors
  # are not dragged in, and a key holding a line feed, which no row can
  # carry, is left out rather than split into two false keys.
  printf '{"x":1,"a\\rb":1,"a":1}\n' > "$FIX/kc-cr-old.json"
  printf '{"x":1,"a\\rb":2,"a":1,"c\\nd":1}\n' > "$FIX/kc-cr-new.json"
  run_probe json_keys_changed "$FIX/kc-cr-old.json" "$FIX/kc-cr-new.json"
  assert_exit "$RC" 0 "a key holding a CR: json_keys_changed answers 0"
  assert_eq "$POUT" "$(printf '1\t1\ta\rb')" \
            "the CR stays inside its one row with both counts, and the line-feed key is left out"
  run_probe eval 'file_diff_capture "'"$FIX"'/kc-cr-old.json" "'"$FIX"'/kc-cr-new.json" old new
    printf "%s" "$FD_KEYS"'
  assert_exit "$RC" 0 "the capture takes a key holding a CR"
  assert_eq "$(printf '%s\n' "$POUT" | head -n1)" "keys:   1 key · +1  -1" \
            "the keys block counts it as the one key that changed"
  assert_eq "$(printf '%s\n' "$POUT" | sed -n 2p)" "  a$(printf '\134')u{D}b       +1  -1" \
            "and shows its CR as the escape, inside the row"
  mkdir -p "$SUB/a/keys"
  printf '{\n  "extra": true,\n  "model": "opus",\n  "permissions": {\n    "ask": ["a"]\n  }\n}\n' \
    > "$SUB/a/keys/set.json"
  ANS='
y
'
  run_pinned review --file "$SUB/a/keys/set.json"
  assert_exit "$RC" 0 "fixture: set.json first approval"
  cp "$SUB/a/keys/set.json" "$FIX/keys-baseline.json"
  printf '{\n  "model": "sonnet",\n  "permissions": {\n    "ask": ["a", "b", "c"]\n  }\n}\n' \
    > "$SUB/a/keys/set.json"
  ANS='
y
'
  run_pinned review --file "$SUB/a/keys/set.json" --baseline "$FIX/keys-baseline.json"
  assert_exit "$RC" 0 "a JSON baseline-diff ceremony records"
  assert_contains "$OUT" "keys:      3 keys · +3  -2" \
                  "the keys block heads with the totals, in the rows' own columns"
  assert_contains "$OUT" "  extra                 -1" \
                  "a removed key sits in the deletion column, the addition side blank"
  assert_contains "$OUT" "  model             +1  -1" \
                  "a key changed on both sides carries both counts"
  assert_contains "$OUT" "  permissions.ask   +2" \
                  "array leaves fold to their key"
  assert_missing "$OUT" "  permissions.ask   +2 " \
                  "a blank deletion side prints nothing trailing"
  # Malformed JSON degrades to the byte diff alone: the summary must fail
  # safe to nothing, never render a wrong structural claim.
  printf '{\n  "model": "opus"\n}\n' > "$SUB/a/keys/broken.json"
  ANS='
y
'
  run_pinned review --file "$SUB/a/keys/broken.json"
  assert_exit "$RC" 0 "fixture: broken.json first approval"
  cp "$SUB/a/keys/broken.json" "$FIX/broken-baseline.json"
  printf '{\n  "model": "opus", oops\n' > "$SUB/a/keys/broken.json"
  ANS='
y
'
  run_pinned review --file "$SUB/a/keys/broken.json" --baseline "$FIX/broken-baseline.json"
  assert_exit "$RC" 0 "a now-malformed JSON file still reviews as bytes"
  assert_contains "$OUT" "diff vs the approved baseline" "the byte diff still renders"
  assert_missing "$OUT" "keys:" "malformed JSON yields no keys line (fail safe to nothing)"
else
  skip "S4 keys-summary JSON cases" "no jq in the trusted PATH"
fi
# jq absent: the structural view answers 1 and emits nothing, so the ceremony
# prints no keys line -- jq stays a hard requirement only where
# --ignore-json-key declares a tolerance. The script pins its OWN trusted
# PATH (and macOS ships /usr/bin/jq), so a caller-env override cannot hide
# jq; a probe variant whose pinned PATH line is rewritten to an empty dir --
# anchored like every other harness sed -- is the honest simulation.
# `command -v jq` is the function's FIRST check, so nothing else needs to
# resolve from that empty dir.
need '^export PATH=/usr/bin:/bin:/usr/sbin:/sbin$' 1 'pinned trusted PATH'
NOJQ="$FIX/nojq-bin"; mkdir -p "$NOJQ"
sed "s#^export PATH=$STUB_PATH\$#export PATH='$NOJQ'#" "$LIB" \
  > "$FIX/nojq-lib.bash"
[ "$(grep -cxF "export PATH='$NOJQ'" "$FIX/nojq-lib.bash")" = 1 ] \
  || bail "NOJQ SED FAILED: the stub's PATH line was not rewritten"
cat > "$FIX/nojq-probe" <<EOF
#!$HARNESS_BASH
set -euo pipefail
fn="\$1"; shift
args=("\$@")
# shellcheck disable=SC1090
. "$FIX/nojq-lib.bash" probe
"\$fn" \${args[@]+"\${args[@]}"}
EOF
chmod 755 "$FIX/nojq-probe"
RC=0
POUT="$("$FIX/nojq-probe" json_keys_changed "$FIX/kc-old.json" "$FIX/kc-new.json" 2>"$ERRF")" || RC=$?
assert_exit "$RC" 1 "no jq in the trusted PATH -> json_keys_changed answers 1 (no structural view)"
assert_eq "$POUT" "" "and emits nothing, so no keys line can render"

# --- hunk labels, from the parse rather than the indentation ----------------
# Each "@@" header carries the key path of the lines its hunk CHANGES,
# computed by label_hunks from jq's stream parser over the same two frozen
# buffers the keys block reads -- so a label follows the document's
# STRUCTURE, and reformatting cannot move it. Fail-safe in every direction:
# a side that does not parse, or a hunk with no parser row beside its changed
# lines, keeps the plain header the diff wrote.
mkdir -p "$SUB/a/hunk"
# Non-JSON content: plain headers, no error. The trailing-space needle is how
# "nothing was appended" is asserted -- a labeled header would carry one.
printf 'one\ntwo\nthree\n' > "$SUB/a/hunk/plain.txt"
ANS='
y
'
run_pinned review --file "$SUB/a/hunk/plain.txt"
assert_exit "$RC" 0 "fixture: plain.txt first approval"
cp "$SUB/a/hunk/plain.txt" "$FIX/hunk-plain.txt"
printf 'one\nTWO\nthree\n' > "$SUB/a/hunk/plain.txt"
ANS='
y
'
run_pinned review --file "$SUB/a/hunk/plain.txt" --baseline "$FIX/hunk-plain.txt"
assert_exit "$RC" 0 "a non-JSON baseline diff reviews without error"
assert_contains "$OUT" "@@ -1,3 +1,3 @@" "and prints its hunk header"
assert_missing "$OUT" "@@ -1,3 +1,3 @@ " "with nothing appended: no label on unparseable content"

# A lone CR inside a line is part of that line: the file diff splits at LF
# only, as every repo diff does, so the change is one line with its CR shown
# as an escape (Apple's diff split at the CR: an unchanged `a` above `-b`).
printf 'a\rb\nc\n' > "$SUB/a/hunk/cr.txt"
ANS='
y
'
run_pinned review --file "$SUB/a/hunk/cr.txt"
assert_exit "$RC" 0 "fixture: cr.txt first approval"
cp "$SUB/a/hunk/cr.txt" "$FIX/hunk-cr.txt"
printf 'a\rX\nc\n' > "$SUB/a/hunk/cr.txt"
ANS='
y
'
run_pinned review --file "$SUB/a/hunk/cr.txt" --baseline "$FIX/hunk-cr.txt"
assert_exit "$RC" 0 "a lone CR inside a line reviews without error"
assert_contains "$OUT" "change:     +1 -1" "as one changed line"
assert_line "$OUT" "@@ -1,2 +1,2 @@" "in a two-line hunk, the CR splitting nothing"
assert_line "$OUT" "-a${BS}u{D}b" "the old line whole, its CR escaped"
assert_line "$OUT" "+a${BS}u{D}X" "and the new line"

if command -v jq >/dev/null 2>&1; then
  # Three levels deep: the WHOLE path, not the top-level key the old
  # -F '^  "' anchor would have named.
  printf '{\n  "a": {\n    "b": {\n      "c": 1,\n      "d": 2\n    }\n  }\n}\n' \
    > "$SUB/a/hunk/deep.json"
  ANS='
y
'
  run_pinned review --file "$SUB/a/hunk/deep.json"
  assert_exit "$RC" 0 "fixture: deep.json first approval"
  cp "$SUB/a/hunk/deep.json" "$FIX/hunk-deep.json"
  printf '{\n  "a": {\n    "b": {\n      "c": 9,\n      "d": 2\n    }\n  }\n}\n' \
    > "$SUB/a/hunk/deep.json"
  ANS='
y
'
  run_pinned review --file "$SUB/a/hunk/deep.json" --baseline "$FIX/hunk-deep.json"
  assert_exit "$RC" 0 "a three-level JSON baseline diff records"
  assert_contains "$OUT" "@@ -3,3 +3,3 @@ a.b.c" \
                  "a change three levels deep is labeled with its full path"

  # THE SPOOF: "inner" is a NESTED key indented at two spaces, which is what
  # the old anchor matched on. The parser is not fooled -- the label is the
  # key's true path, and the planted section name never appears.
  printf '{\n  "outer": {\n  "inner": {\n      "deep": 1,\n      "other": 2\n    }\n  }\n}\n' \
    > "$SUB/a/hunk/spoof.json"
  ANS='
y
'
  run_pinned review --file "$SUB/a/hunk/spoof.json"
  assert_exit "$RC" 0 "fixture: spoof.json first approval"
  cp "$SUB/a/hunk/spoof.json" "$FIX/hunk-spoof.json"
  printf '{\n  "outer": {\n  "inner": {\n      "deep": 7,\n      "other": 2\n    }\n  }\n}\n' \
    > "$SUB/a/hunk/spoof.json"
  ANS='
y
'
  run_pinned review --file "$SUB/a/hunk/spoof.json" --baseline "$FIX/hunk-spoof.json"
  assert_exit "$RC" 0 "a spoofed-indentation baseline diff records"
  assert_contains "$OUT" "@@ -3,3 +3,3 @@ outer.inner.deep" \
                  "a nested key indented at two spaces is labeled by its TRUE path"
  assert_missing "$OUT" '@@ -3,3 +3,3 @@   "inner": {' \
                  "and the planted section name is nowhere on the header"

  # A change on a container's LAST line: the closing-bracket attribution quirk
  # is absorbed, and the label names the container the line belongs to.
  printf '{\n  "sandbox": {\n    "filesystem": {\n      "allowRead": [\n        "/a",\n        "/b"\n      ]\n    }\n  },\n  "last": 1\n}\n' \
    > "$SUB/a/hunk/last.json"
  ANS='
y
'
  run_pinned review --file "$SUB/a/hunk/last.json"
  assert_exit "$RC" 0 "fixture: last.json first approval"
  cp "$SUB/a/hunk/last.json" "$FIX/hunk-last.json"
  printf '{\n  "sandbox": {\n    "filesystem": {\n      "allowRead": [\n        "/a",\n        "/z"\n      ]\n    }\n  },\n  "last": 1\n}\n' \
    > "$SUB/a/hunk/last.json"
  ANS='
y
'
  run_pinned review --file "$SUB/a/hunk/last.json" --baseline "$FIX/hunk-last.json"
  assert_exit "$RC" 0 "a last-line change reviews"
  assert_contains "$OUT" "@@ -5,3 +5,3 @@ sandbox.filesystem.allowRead" \
                  "a change on a container's last line labels the container"

  # An element APPENDED to an array -- the allowRead case this began with.
  # The label is spelled the way the keys block spells its rows, so the same
  # string appears in both places.
  printf '{\n  "sandbox": {\n    "filesystem": {\n      "allowRead": [\n        "/a",\n        "/b"\n      ]\n    }\n  },\n  "last": 1\n}\n' \
    > "$SUB/a/hunk/arr.json"
  ANS='
y
'
  run_pinned review --file "$SUB/a/hunk/arr.json"
  assert_exit "$RC" 0 "fixture: arr.json first approval"
  cp "$SUB/a/hunk/arr.json" "$FIX/hunk-arr.json"
  printf '{\n  "sandbox": {\n    "filesystem": {\n      "allowRead": [\n        "/a",\n        "/b",\n        "/c"\n      ]\n    }\n  },\n  "last": 1\n}\n' \
    > "$SUB/a/hunk/arr.json"
  ANS='
y
'
  run_pinned review --file "$SUB/a/hunk/arr.json" --baseline "$FIX/hunk-arr.json"
  assert_exit "$RC" 0 "an array-append baseline diff records"
  assert_contains "$OUT" "@@ -5,3 +5,4 @@ sandbox.filesystem.allowRead" \
                  "an element appended to an array labels the array"
  assert_contains "$OUT" "  sandbox.filesystem.allowRead   +1" \
                  "and the label is findable as a row in the keys block above it"
else
  skip "S4 hunk-label JSON cases" "no jq in the trusted PATH"
fi

# ---------------------------------------------------------------------------
say "S5: tombstone"
# ---------------------------------------------------------------------------
mkdir -p "$SUB/t"
printf 'still here\n' > "$SUB/t/live.txt"
ANS='
y
'
run_pinned review --file "$SUB/t/live.txt"
assert_exit "$RC" 0 "fixture: live.txt approved"
run_pinned tombstone "$SUB/t/live.txt"
assert_exit "$RC" 1 "tombstone refuses while the path exists"
assert_contains "$OUT" "still exists" "refusal names the reason"

rm -f "$SUB/t/live.txt"
ANS='y
'
run_pinned tombstone "$SUB/t/live.txt"
assert_exit "$RC" 0 "tombstone records once the path is gone"
assert_contains "$OUT" "tombstone this path? [y/N]" "the question names its object with a noun"
assert_missing "$OUT" "tombstone $SUB" "and holds no path"
assert_eq "$(lines_before "$OUT" "tombstone this path?" 3)" \
  "path:       gone  $SUB/t/live.txt|slot:       pin   $(slot_of "$SUB/t/live.txt")|verify then refuses this path until it is re-approved.|" \
  "the rows, each state a column before its path, then what the tombstone means, directly above it"
assert_contains "$OUT" "tombstoned" "ceremony confirms the tombstone"
LIVE_SLOT="$(slot_of "$SUB/t/live.txt")"
assert_file "$LIVE_SLOT/tombstone" "tombstone state file written"
assert_eq "$(count_state "$LIVE_SLOT")" 1 "tombstone replaced the pin (exactly one state)"
ANS=""
run_pinned verify "$SUB/t/live.txt"
assert_exit "$RC" 0 "tombstoned and absent verifies 0"

# --yes answers tombstone's own y/N too: no answer is read, and the record
# is retired all the same. The machine checks still refuse.
printf 'quiet one\n' > "$SUB/t/quiet.txt"
ANS='
y
'
run_pinned review --file "$SUB/t/quiet.txt"
assert_exit "$RC" 0 "fixture: quiet.txt approved"
ANS=""
run_pinned tombstone "$SUB/t/quiet.txt" --yes
assert_exit "$RC" 1 "tombstone --yes still refuses a path that exists"
rm -f "$SUB/t/quiet.txt"
run_pinned tombstone --yes "$SUB/t/quiet.txt"
assert_exit "$RC" 0 "tombstone --yes records with no answer on the terminal (flag before the path)"
assert_missing "$OUT" "[y/N]" "and asks nothing"
assert_contains "$OUT" "✓ tombstoned:" "and confirms the tombstone"
assert_file "$(slot_of "$SUB/t/quiet.txt")/tombstone" "the tombstone state file is written"
run_pinned tombstone "$SUB/t/never-pinned.txt" --yes
assert_exit "$RC" 1 "tombstone --yes refuses a path with no record"

# The path is the caller's own bytes: a hidden character in it shows as an
# escape on every row and verdict it is on, never raw.
ZW="$(printf '\342\200\213')"
printf 'hidden\n' > "$SUB/t/zw${ZW}.txt"
ANS='
y
'
run_pinned review --file "$SUB/t/zw${ZW}.txt"
assert_exit "$RC" 0 "fixture: a path holding a zero-width space is approved"
# Refusals on stderr end on the path, escaped, like every row.
ANS=""
run_pinned tombstone "$SUB/t/zw${ZW}.txt"
assert_exit "$RC" 1 "tombstone refuses the zero-width-space path while it exists"
assert_contains "$OUT" "not what's live: $SUB/t/zw${BS}u{200B}.txt" "the refusal ends on the escaped path"
assert_missing "$OUT" "$ZW" "and shows nothing raw"
run_pinned tombstone "$SUB/t/zw${ZW}never.txt"
assert_contains "$OUT" "nothing to tombstone: $SUB/t/zw${BS}u{200B}never.txt" \
  "the no-slot refusal escapes the path too"
assert_missing "$OUT" "$ZW" "and shows nothing raw"
run_pinned rekey "$SUB/t/zw${ZW}.txt" "$SUB/t/zw${ZW}.txt"
assert_contains "$OUT" "old and new name the same path: $SUB/t/zw${BS}u{200B}.txt" \
  "a rekey refusal escapes the path"
assert_missing "$OUT" "$ZW" "and shows nothing raw"
rm -f "$SUB/t/zw${ZW}.txt"
ANS=""
run_preview tombstone "$SUB/t/zw${ZW}.txt"
assert_contains "$OUT" "tombstone '$SUB/t/zw${BS}u{200B}.txt'" "the tombstone sudo line escapes the path"
assert_missing "$OUT" "$ZW" "and the preview shows nothing raw"
ANS='y
'
run_pinned tombstone "$SUB/t/zw${ZW}.txt"
assert_exit "$RC" 0 "tombstone retires the path holding a zero-width space"
assert_contains "$OUT" "path:       gone  $SUB/t/zw${BS}u{200B}.txt" \
  "the path row shows the hidden character as an escape"
assert_contains "$OUT" "✓ tombstoned: $SUB/t/zw${BS}u{200B}.txt" "and so does the verdict"
assert_missing "$OUT" "$ZW" "the raw character never reaches the screen"
ANS=""
run_pinned tombstone "$SUB/t/zw${ZW}.txt"
assert_contains "$OUT" "already tombstoned: $SUB/t/zw${BS}u{200B}.txt" \
  "the already-tombstoned line escapes it too"
assert_missing "$OUT" "$ZW" "and shows nothing raw"

printf 'resurrected\n' > "$SUB/t/live.txt"
run_pinned verify "$SUB/t/live.txt"
assert_exit "$RC" 13 "the file reappearing turns the verdict into 13"

mkdir -p "$SUB/t/wholesale"
printf 'doomed subtree\n' > "$SUB/t/wholesale/conf.json"
ANS='
y
'
run_pinned review --file "$SUB/t/wholesale/conf.json"
assert_exit "$RC" 0 "fixture: file inside a doomed directory approved"
rm -rf "$SUB/t/wholesale"
ANS='y
'
run_pinned tombstone "$SUB/t/wholesale/conf.json"
assert_exit "$RC" 0 "tombstone works when the parent dir was removed wholesale (regression)"
assert_contains "$OUT" "tombstoned" "wholesale removal is tombstonable"
ANS=""
run_pinned verify "$SUB/t/wholesale/conf.json"
assert_exit "$RC" 0 "the wholesale-removed path now verifies 0"

# ---------------------------------------------------------------------------
say "S6: write_slot_state / malformed slots"
# ---------------------------------------------------------------------------
STATE_SLOT="$FIX/statetest/slot"
TREE_DMODE=755 TREE_FMODE=644 "$PROBE" write_slot_state "$STATE_SLOT" pin.sha256 \
  "0000000000000000000000000000000000000000000000000000000000000000  /x"
assert_file "$STATE_SLOT/pin.sha256" "write_slot_state wrote the pin"
TREE_DMODE=755 TREE_FMODE=644 "$PROBE" write_slot_state "$STATE_SLOT" rev.git \
  "1111111111111111111111111111111111111111"
assert_absent "$STATE_SLOT/pin.sha256" "replacing a pin with a rev removes the old state file"
assert_file "$STATE_SLOT/rev.git" "the new state file is in place"
assert_eq "$(count_state "$STATE_SLOT")" 1 "exactly-one-of invariant holds after replacement"

printf 'two states\n' > "$SUB/malformed.txt"
seed_pin "$SUB/malformed.txt" "$(digest_of "$SUB/malformed.txt")"
seed_tombstone "$SUB/malformed.txt"
MAL_SLOT="$(slot_of "$SUB/malformed.txt")"
assert_eq "$(count_state "$MAL_SLOT")" 2 "fixture: slot really holds two state files"
ANS=""
run_pinned verify "$SUB/malformed.txt"
assert_exit "$RC" 1 "a malformed slot exits off-contract (1, not 0/10)"
assert_contains "$OUT" "malformed slot" "the refusal names the malformation"

# ---------------------------------------------------------------------------
say "S7: list"
# ---------------------------------------------------------------------------
mkdir -p "$SUB/l/sub" "$SUB/l/subx" "$SUB/l/Application Support"
printf 'listed one\n' > "$SUB/l/sub/plain.txt"
printf 'listed two\n' > "$SUB/l/Application Support/x.json"
printf 'listed three\n' > "$SUB/l/subx/nearmiss.txt"
printf 'listed four\n' > "$SUB/l/bracket[1].conf"
seed_pin "$SUB/l/sub/plain.txt"              "$(digest_of "$SUB/l/sub/plain.txt")"
seed_pin "$SUB/l/Application Support/x.json" "$(digest_of "$SUB/l/Application Support/x.json")"
seed_pin "$SUB/l/subx/nearmiss.txt"          "$(digest_of "$SUB/l/subx/nearmiss.txt")"
seed_pin "$SUB/l/bracket[1].conf"            "$(digest_of "$SUB/l/bracket[1].conf")"
seed_tombstone "$SUB/l/never-again.txt"

# Every field of one pin is status's job; list has the index and json.
run_pinned list -v
assert_exit "$RC" 1 "list has no -v view"
assert_contains "$OUT" "unknown list option: -v" "and the refusal names the option"

# The default view: an index, files grouped under their directory. A directory
# below another listed directory folds into it, so $SUB/l heads all four.
run_pinned list --under "$SUB/l"
assert_exit "$RC" 0 "list exits 0"
assert_contains "$OUT" "files  4 in 1 directory" "the files section counts its pins and directories"
assert_eq "$(grep -cxF "  $SUB/l" "$OUT" || true)" 1 "the directory heads its files on a line of its own"
assert_contains "$OUT" "    ✓ current  sub/plain.txt" "a file row reads its state first, then its name relative to its directory"
assert_eq "$(grep -c ' $' "$OUT" || true)" 0 "no row ends in padding: the name is last and never padded"
assert_eq "$(grep -cE '^ {5,}[^ ]' "$OUT" || true)" 0 "a current row gets no reason line"
assert_contains "$OUT" "4 current" "the counts line tallies the live states"
assert_missing  "$OUT" "sha256:" "the default view leaves digests to status and json"
assert_missing  "$OUT" "never-again.txt" "the default view omits tombstoned slots"
assert_missing  "$OUT" "repos  " "a tier with no repo pins prints no repos section"
# Live state follows the file: an edit reads as changed, a removal as gone,
# and --stale keeps only those two.
printf 'listed one, edited\n' > "$SUB/l/sub/plain.txt"
mv "$SUB/l/subx/nearmiss.txt" "$SUB/l/subx/nearmiss.moved"
run_pinned list --under "$SUB/l"
assert_contains "$OUT" "    ∂ changed  sub/plain.txt" "an edited file reads as changed"
assert_contains "$OUT" "∅ gone" "a removed file reads as gone"
assert_contains "$OUT" "2 current · 1 changed · 1 gone" "and the counts line names each state once"
# The state column holds the counts line's word for the state, as wide as
# the widest word the section shows, so every name starts in one column. A
# state that says more than its word says it on a dim line under its row,
# starting where the name does.
assert_eq "$(next_line "$OUT" "    ∂ changed  sub/plain.txt")" "               changed since approval" \
  "a changed row says why on the line under it, starting where the name does"
assert_contains "$OUT" "    ∅ gone     subx/nearmiss.txt" "a shorter word is padded to the widest one shown"
assert_eq "$(grep -cE '^ {5,}[^ ]' "$OUT" || true)" 1 "a state its word says in full (current, gone) gets no reason line"
assert_eq "$(grep -c ' $' "$OUT" || true)" 0 "no line ends in spaces, a reason line included"
L_COLS="$(LC_ALL=C awk '/^    (\342\234\223|\342\210\202|\342\210\205|\342\234\227) / {
  t = $0; gsub(/[\200-\277]/, "", t); match(t, /^    . [a-z]+ +/); print RLENGTH }' "$OUT" | sort -u)"
assert_eq "$L_COLS" "15" "every file name starts in the same column, past the widest word"
run_pinned list --stale --under "$SUB/l"
assert_contains "$OUT" "plain.txt" "--stale keeps the changed file"
assert_contains "$OUT" "nearmiss.txt" "and the gone one"
assert_missing  "$OUT" "x.json" "and drops what is current"
run_pinned list --stale --under "$SUB/l/subx"
assert_contains "$OUT" "    ∅ gone  nearmiss.txt" "a section of gone rows is as wide as gone, the widest word it shows"
printf 'listed one\n' > "$SUB/l/sub/plain.txt"
mv "$SUB/l/subx/nearmiss.moved" "$SUB/l/subx/nearmiss.txt"
run_pinned list --stale --under "$SUB/l"
assert_contains "$OUT" "✓ Every pin is current." "--stale over a current set says so"
run_pinned list --under "$SUB/l/nothing-here"
assert_exit "$RC" 0 "an empty filtered listing exits 0"
assert_contains "$OUT" "No pins match." "and says nothing matched"
run_pinned list --repos --under "$SUB/l"
assert_contains "$OUT" "No pins match." "--repos over files only matches nothing"

# --format json, the machine form. Stderr stays apart so the document is
# parsed alone.
if command -v jq >/dev/null 2>&1; then
  run_pinned_split list --format json
  assert_exit "$RC" 0 "list --format json exits 0"
  assert_eq "$(jq -r '.schema' "$OUT")" 1 "the document names schema 1"
  assert_eq "$(jq -r --arg p "$SUB/l/Application Support/x.json" \
                 '.pins[] | select(.path == $p) | [.type, .kind, .digest, .custody, (.problems | length)] | map(tostring) | join(" ")' "$OUT")" \
            "file sha256 $(digest_of "$SUB/l/Application Support/x.json") none 0" \
            "a file entry carries its type, kind, full digest, custody and no problems"
  assert_eq "$(jq --arg p "$SUB/l/bracket[1].conf" '[.pins[] | select(.path == $p)] | length' "$OUT")" 1 \
            "a path with glob metacharacters is one exact string"
  assert_eq "$(jq '[.pins[] | select(.path | endswith("never-again.txt"))] | length' "$OUT")" 0 \
            "the json form omits tombstoned slots too"
  assert_eq "$(jq -c '[.pins[] | keys | length] | unique' "$OUT")" '[9]' \
            "every entry carries all nine keys"
  run_pinned_split list --format json --under "$SUB/l/sub"
  assert_eq "$(jq -r '[.pins[].path] | join(",")' "$OUT")" "$SUB/l/sub/plain.txt" \
            "--under filters the json form at the same component boundary"
  run_pinned_split list --format json --under "$SUB/l/nothing-here"
  assert_exit "$RC" 0 "an empty json listing exits 0"
  assert_eq "$(jq -c . "$OUT")" '{"schema":1,"pins":[]}' \
            "and is an empty pins array, never a sentinel string"
  run_pinned_split list --format json --under /
  assert_eq "$(jq '.pins | length' "$OUT")" "$(jq '.pins | length' < <("$STUB" list --format json))" \
            "--under / lists every pin"
  # jq 1.6 (Debian 12) drops NUL bytes at the very end of its input, so the
  # stream ends with a marker after the last NUL, and the program refuses a
  # stream without it rather than printing a short listing. Both run the
  # stub's own LIST_JSON.
  list_prog="$(awk '/^LIST_JSON=/{on=1; sub(/^LIST_JSON=./, "")} on{print} on && /'"'"'$/{exit}' "$STUB")"
  list_prog="${list_prog%\'}"
  tail_rc=0
  tail_err="$(printf '/a\0file\0sha256\0abc\0\0\0\0kept' | jq -Rs "$list_prog" 2>&1 >/dev/null)" || tail_rc=$?
  assert_exit "$tail_rc" 5 "a stream that lost its tail stops jq"
  assert_eq "$tail_err" "jq: error (at <stdin>:0): pinned: list stream lost its end marker" \
            "and names the lost end marker"
  assert_eq "$(printf '/a\0file\0sha256\0abc\0\0\0\0kept\0\0end' | jq -c "$list_prog" -Rs)" \
            '{"schema":1,"pins":[{"path":"/a","type":"file","kind":"sha256","digest":"abc","record_path":null,"release":null,"ignored":null,"custody":"kept","problems":[]}]}' \
            "a stream with the marker keeps its trailing empty fields"
else
  skip "S7 list --format json cases" "no jq in the trusted PATH"
fi
run_pinned list --format yaml
assert_exit "$RC" 1 "an unknown list format is refused"
assert_contains "$OUT" "unknown list format (text or json): yaml" "and the refusal names it, last"

run_pinned list --under "$SUB/l/sub"
assert_exit "$RC" 0 "list --under exits 0"
assert_contains "$OUT" "plain.txt" "--under keeps paths below the directory"
assert_missing  "$OUT" "nearmiss.txt" "--under matches at a component boundary (/l/sub is not /l/subx)"
assert_missing  "$OUT" "bracket[1].conf" "--under filters out unrelated pins"

# CUSTODY is stated on every file entry, held or not: a consumer that asks
# list must never have to stat the slot to learn whether the bytes are there.
# One fixture directory per case, so --under scopes the output to exactly one
# entry and its fields (a global grep could not tell which entry a field
# belongs to).
mkdir -p "$SUB/l/held" "$SUB/l/unheld"
printf 'in custody\n' > "$SUB/l/held/kept.txt"
printf 'not in custody\n' > "$SUB/l/unheld/loose.txt"
seed_pin "$SUB/l/held/kept.txt"     "$(digest_of "$SUB/l/held/kept.txt")"
seed_pin "$SUB/l/unheld/loose.txt"  "$(digest_of "$SUB/l/unheld/loose.txt")"
cp "$SUB/l/held/kept.txt" "$(slot_file_of "$SUB/l/held/kept.txt" approved)"
chmod 640 "$(slot_file_of "$SUB/l/held/kept.txt" approved)"

if command -v jq >/dev/null 2>&1; then
  run_pinned_split list --format json --under "$SUB/l/held"
  assert_eq "$(jq -r '.pins[0].custody' "$OUT")" kept "the json form states held custody as kept"
  run_pinned_split list --format json --under "$SUB/l/unheld"
  assert_eq "$(jq -r '.pins[0].custody' "$OUT")" none "and a copy-less slot as none"
fi

# status follows the custody-on-every-record rule too (the block sits
# outside the ignore branch): a byte-exact, declaration-free slot reports
# its custody in both directions.
run_pinned status "$SUB/l/held/kept.txt"
assert_exit "$RC" 0 "status exits 0 for the byte-exact held slot"
assert_contains "$OUT" "custody:" "status reports custody without any ignored declaration"
assert_contains "$OUT" "approved bytes kept in the slot" "and names the held direction"

run_pinned status "$SUB/l/unheld/loose.txt"
assert_exit "$RC" 0 "status exits 0 for the copy-less slot"
assert_contains "$OUT" "custody:" "status reports custody on the copy-less slot too"
assert_contains "$OUT" "or re-approve with --store" "and says how to gain it"

# ---------------------------------------------------------------------------
say "S8: repo review"
# ---------------------------------------------------------------------------
REPO_FIX="$FIX/repofix"
mkdir -p "$REPO_FIX"
hgit() { # scrubbed git against the fixture repo ONLY (never cwd)
  env -i PATH="$PATH" HOME=/var/empty \
    GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null \
    git -C "$REPO_FIX" -c init.defaultBranch=main -c user.name=harness \
    -c user.email=harness@example.invalid -c commit.gpgsign=false \
    -c core.hooksPath=/dev/null "$@"
}
GIT_OK=0
if hgit init -q >/dev/null 2>&1 && [ "$(hgit rev-parse --show-toplevel 2>/dev/null)" = "$REPO_FIX" ]; then
  GIT_OK=1
  ok "git fixture is its own repository (no parent-repo fall-through)"
else
  fail "git init in scratch failed -- run this harness with the sandbox OFF"
fi

if [ "$GIT_OK" -eq 1 ]; then
  printf 'fixture\n' > "$REPO_FIX/file.txt"
  hgit add file.txt >/dev/null
  hgit commit -q -m "fixture commit" >/dev/null
  HEAD_HASH="$(hgit rev-parse 'HEAD^{commit}')"
  REPO_SLOT="$(slot_of "$REPO_FIX")"

  # REGRESSION: sgit must not read through repo-owner-writable object
  # rewrites. A same-UID process can plant refs/replace/<rev> (every read
  # of <rev> returns a crafted object), info/grafts (a rewritten parent
  # list) or a shallow file (parents cut off). Each is exercised through the
  # probe against the real sgit, with a CONTROL through plain git proving
  # the canary bites on this git version. Repo state is restored after.
  printf 'crafted\n' > "$REPO_FIX/file.txt"
  hgit add file.txt >/dev/null
  hgit commit -q -m "crafted sibling" >/dev/null
  CRAFT_HASH="$(hgit rev-parse 'HEAD^{commit}')"
  hgit reset -q --hard "$HEAD_HASH"
  hgit replace "$HEAD_HASH" "$CRAFT_HASH"
  assert_eq "$(hgit cat-file -p "$HEAD_HASH:file.txt")" "crafted" \
    "CONTROL: plain git reads the approved rev through the replace ref"
  POUT="$(repo="$REPO_FIX" "$LIVE_PROBE" sgit cat-file -p "$HEAD_HASH:file.txt" 2>"$ERRF")" || true
  assert_eq "$POUT" "fixture" "sgit reads the approved rev's TRUE tree despite a replace ref"
  hgit replace -d "$HEAD_HASH" >/dev/null
  printf '%s %s\n' "$HEAD_HASH" "$CRAFT_HASH" > "$REPO_FIX/.git/info/grafts"
  assert_eq "$(hgit -c advice.graftFileDeprecated=false rev-list --parents -1 "$HEAD_HASH" | wc -w | tr -d ' ')" 2 \
    "CONTROL: plain git gives the approved rev a grafted parent"
  POUT="$(repo="$REPO_FIX" "$LIVE_PROBE" sgit rev-list --parents -1 "$HEAD_HASH" 2>"$ERRF")" || true
  assert_eq "$(printf '%s' "$POUT" | wc -w | tr -d ' ')" 1 \
    "sgit sees the approved rev's TRUE parents despite a graft"
  rm -f "$REPO_FIX/.git/info/grafts"
  printf '%s\n' "$CRAFT_HASH" > "$REPO_FIX/.git/shallow"
  assert_eq "$(hgit rev-list --parents -1 "$CRAFT_HASH" | wc -w | tr -d ' ')" 1 \
    "CONTROL: plain git reads the crafted rev as parentless under a shallow mark"
  POUT="$(repo="$REPO_FIX" "$LIVE_PROBE" sgit rev-list --parents -1 "$CRAFT_HASH" 2>"$ERRF")" || true
  assert_eq "$(printf '%s' "$POUT" | wc -w | tr -d ' ')" 2 \
    "sgit sees the crafted rev's TRUE parent despite a shallow mark"
  rm -f "$REPO_FIX/.git/shallow"
  assert_eq "$(hgit rev-parse 'HEAD^{commit}')" "$HEAD_HASH" "fixture repo restored to its first commit"

  # sgit_diff is plain text and color_diff colors it (S21 has the renderer's
  # own cases): git's escapes would end in its bare `ESC[m` reset, ours never.
  POUT="$(repo="$REPO_FIX" "$LIVE_PROBE" eval "HL_ON=1; sgit_diff $HEAD_HASH $CRAFT_HASH | color_diff" 2>"$ERRF")" || true
  printf '%s\n' "$POUT" > "$OUT"
  assert_contains "$OUT" $'\033[1;35mdiff --git a/file.txt b/file.txt\033[0m' "a git diff's file header is colored by color_diff"
  assert_contains "$OUT" $'\033[31m-fixture\033[0m' "a git diff's removed line is colored by color_diff"
  assert_missing "$OUT" $'\033[m' "sgit_diff itself emits no color"
  POUT="$(repo="$REPO_FIX" "$LIVE_PROBE" eval "HL_ON=; sgit_diff $HEAD_HASH $CRAFT_HASH | color_diff" 2>"$ERRF")" || true
  assert_eq "$POUT" "$(hgit diff --no-ext-diff --no-textconv "$HEAD_HASH" "$CRAFT_HASH")" \
    "color off: the rendered git diff is git's plain text, byte for byte"

  # REGRESSION (was a KNOWN-BUG lock): a FIRST-EVER repo approval must
  # succeed with no pre-existing slot dir. do_approve used to walk ancestry
  # through the not-yet-created slot (`verify_ancestry "$slot/rev.git"`
  # unconditionally), read the failed stat's empty owner as "not root", and
  # refuse every brand-new repo -- the same defect review --file fixed
  # with its `[ -d "$slot" ]` branch (see S4). The slot dir is deliberately
  # NOT pre-created here: its absence is the case under test.
  ANS='
y
'
  run_pinned review "$REPO_FIX"
  assert_exit "$RC" 0 "first-ever repo approval succeeds (no slot dir pre-created)"
  assert_contains "$OUT" "--- full tree (diff from empty) ---" "first approval shows the full tree"
  # ROWS DO NOT REPEAT WITHOUT A BODY BETWEEN: the gate stands directly
  # under the identity block, which already holds the repo and the commit.
  assert_eq "$(lines_before "$OUT" "review the full tree;" 3)" \
    "repo:       $REPO_FIX|git HEAD:   $HEAD_HASH  fixture commit|pinned:     (none -- first approval: full tree review)|" \
    "the full-tree gate stands under the identity block, no row repeated"
  assert_eq "$(grep -c "^repo:" "$OUT")" 2 "the repo row repeats once, over the diff only"
  assert_eq "$(lines_before "$OUT" "approve this candidate?" 2)" \
    "repo:       $REPO_FIX|candidate:  $HEAD_HASH|" \
    "after the diff the question stands under the repo and the candidate"
  assert_contains "$OUT" "--- end of diff: 1 file +1 -0 ---" \
    "the full-tree review leaves a closing rule with its totals"
  assert_contains "$OUT" "✓ approved: ${HEAD_HASH:0:10} in $REPO_FIX" \
    "ceremony confirms what it approved: the short hash, then the repo"
  # LABEL OWNERSHIP: a source prefix names whose fact a row states, so the
  # revision under ceremony -- which is nobody's record yet -- is the
  # candidate, not a bare "commit".
  assert_contains "$OUT" "git HEAD:" "an untagged ceremony states whose fact the revision is"
  assert_file "$REPO_SLOT/rev.git" "rev.git written"
  assert_eq "$(rev_in "$REPO_SLOT/rev.git")" "$HEAD_HASH" "rev.git holds the approved commit"
  assert_eq "$(count_state "$REPO_SLOT")" 1 "repo slot holds exactly one state file"

  # The generic resolver (S11) and the repo ceremony must key the SAME dir:
  # one canonicalization, one encoding, no consumer-visible drift.
  ANS=""
  run_pinned slot "$REPO_FIX"
  assert_exit "$RC" 0 "slot on a repo exits 0"
  assert_eq "$(cat "$OUT")" "$REPO_SLOT" "slot names the very dir the repo ceremony wrote"

  ANS=""
  run_pinned status "$REPO_FIX"
  assert_exit "$RC" 0 "status exits 0"
  assert_contains "$OUT" "HEAD is approved" "status reports the pin as approved"

  ANS=""
  run_pinned review "$REPO_FIX"
  assert_exit "$RC" 0 "re-approving the same HEAD needs no answer"
  assert_contains "$OUT" "already pinned" "re-approval short-circuits"

  printf 'second\n' > "$REPO_FIX/file.txt"
  hgit commit -q -am "second commit" >/dev/null
  ANS=""
  run_pinned status "$REPO_FIX"
  assert_exit "$RC" 0 "status after a new commit exits 0"
  assert_contains "$OUT" "HEAD is not approved" "status reports drift from the pin"

  run_pinned list --repos
  assert_contains "$OUT" "repos  " "the default view heads a repos section"
  assert_contains "$OUT" "${REPO_FIX##*/}" "and names the repo by its directory"
  # THE ROW GRAMMAR: the state's word first, padded to the widest word in
  # the section, then the short hash, and the name LAST, never padded. What
  # the word leaves out goes on the line under the row, where the hash starts.
  assert_eq "$(grep -cE "^  ∂ changed  [0-9a-f]{7}  ${REPO_FIX##*/}\$" "$OUT" || true)" 1 \
    "a repo row reads state, short hash, then the name, last"
  assert_eq "$(next_line "$OUT" "$(grep -m1 -E "^  ∂ changed  [0-9a-f]{7}  ${REPO_FIX##*/}\$" "$OUT")")" \
    "             1 commit past the pin" "and the commits past the pin under it, where the hash starts"
  assert_eq "$(grep -c ' $' "$OUT" || true)" 0 "no repo row or reason line ends in spaces"
  assert_contains "$OUT" "Review the repos past their pin:" "a repo past its pin gets the review line"
  assert_contains "$OUT" "pinned review $REPO_FIX" "naming the command that approves it"
  assert_missing  "$OUT" "plain.txt" "--repos leaves out the file pins"

  # read_rev's length invariant, on the repo slot itself (last: it wrecks it).
  printf 'deadbeef  %s\n' "$REPO_FIX" > "$REPO_SLOT/rev.git"
  ANS=""
  run_pinned status "$REPO_FIX"
  assert_exit "$RC" 1 "a short rev.git is refused by read_rev"
  assert_contains "$OUT" "not rev.git's (40 or 64 hex): " "the refusal names the length invariant, the record last"
fi

# Slot parsing without git: hand-written rev.git slots at non-repo paths.
seed_rev "$SUB/handwritten.conf" "1234567890abcdef1234567890abcdef12345678"
ANS=""
run_pinned status "$SUB/handwritten.conf"
assert_exit "$RC" 0 "a well-formed hand-written rev.git slot parses"
assert_contains "$OUT" "1234567890abcdef1234567890abcdef12345678" "status prints the recorded rev"
assert_contains "$OUT" "a repo pin at a non-directory path" "status flags the shape mismatch"

seed_rev "$SUB/corruptrev.conf" "nothex"
ANS=""
run_pinned list
assert_exit "$RC" 0 "list survives a corrupt rev slot"
assert_eq "$(grep -A1 -E '^ +✗ broken +.*corruptrev\.conf$' "$OUT" | tail -n1 | sed 's/^ *//')" "corrupt record" \
  "list flags a corrupt rev slot as broken, the reason under its row, instead of printing a digest"
assert_contains "$OUT" "broken" "and counts it as broken"
if command -v jq >/dev/null 2>&1; then
  run_pinned_split list --format json
  assert_eq "$(jq -r --arg p "$SUB/corruptrev.conf" \
                 '.pins[] | select(.path == $p) | [(.digest | tostring), (.problems | join(","))] | join(" ")' "$OUT")" \
            "null record-corrupt" "the json form gives a corrupt slot no digest and a problem code"
fi

# ---------------------------------------------------------------------------
say "S8b: batch repo review (multiple repos, one invocation)"
# ---------------------------------------------------------------------------
if [ "$GIT_OK" -eq 1 ]; then
  bgit() { # repo git-args... -- scrubbed git against ONE named fixture repo
    local r="$1"; shift
    env -i PATH="$PATH" HOME=/var/empty \
      GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null \
      git -C "$r" -c init.defaultBranch=main -c user.name=harness \
      -c user.email=harness@example.invalid -c commit.gpgsign=false \
      -c core.hooksPath=/dev/null "$@"
  }
  REPO_A="$FIX/batch-a"; REPO_B="$FIX/batch-b"
  mkdir -p "$REPO_A" "$REPO_B"
  bgit "$REPO_A" init -q; printf 'a1\n' > "$REPO_A/f"; bgit "$REPO_A" add f; bgit "$REPO_A" commit -q -m a1
  bgit "$REPO_B" init -q; printf 'b1\n' > "$REPO_B/f"; bgit "$REPO_B" add f; bgit "$REPO_B" commit -q -m b1
  A_SLOT="$(slot_of "$REPO_A")"; B_SLOT="$(slot_of "$REPO_B")"

  # A first approval under --trust: nothing stands between the identity
  # block and the question, so no row repeats, and the alarm prints flush
  # inside the question block.
  REPO_T="$FIX/trust-first"
  mkdir -p "$REPO_T"
  bgit "$REPO_T" init -q; printf 't1\n' > "$REPO_T/f"; bgit "$REPO_T" add f; bgit "$REPO_T" commit -q -m t1
  T_HASH="$(bgit "$REPO_T" rev-parse 'HEAD^{commit}')"
  ANS='y
'
  run_pinned review "$REPO_T" --trust
  assert_exit "$RC" 0 "a first approval with --trust records"
  assert_eq "$(rev_in "$(slot_of "$REPO_T")/rev.git")" "$T_HASH" "and pins the candidate"
  assert_eq "$(grep -c "^repo:" "$OUT")" 1 "the repo row is not repeated with nothing between"
  assert_eq "$(lines_before "$OUT" "approve this candidate?" 4 | cut -d'|' -f1-2)" \
    "pinned:     (none)|!!! FIRST APPROVAL WITH --trust !!!" \
    "the alarm follows the identity block flush, directly above the question"

  # Two first-ever approvals in ONE invocation: sequential ceremonies, two
  # answers on one stdin, one summary line.
  ANS='
y

y
'
  run_pinned review "$REPO_A" "$REPO_B"
  assert_exit "$RC" 0 "batch review of two repos exits 0"
  assert_file "$A_SLOT/rev.git" "first repo's rev.git written"
  assert_file "$B_SLOT/rev.git" "second repo's rev.git written"
  assert_eq "$(rev_in "$A_SLOT/rev.git")" "$(bgit "$REPO_A" rev-parse 'HEAD^{commit}')" "first pin holds repo A's HEAD"
  assert_eq "$(rev_in "$B_SLOT/rev.git")" "$(bgit "$REPO_B" rev-parse 'HEAD^{commit}')" "second pin holds repo B's HEAD"
  assert_contains "$OUT" "2 approved, 0 declined, 0 already pinned" "batch summary counts both"

  # A decline skips ONLY that repo (the file ceremony's contract): repo A
  # declined keeps its old pin, repo B is approved, exit stays 0.
  A_OLD="$(rev_in "$A_SLOT/rev.git")"
  printf 'a2\n' > "$REPO_A/f"; bgit "$REPO_A" commit -q -am a2
  printf 'b2\n' > "$REPO_B/f"; bgit "$REPO_B" commit -q -am b2
  ANS='
n

y
'
  run_pinned review "$REPO_A" "$REPO_B"
  assert_exit "$RC" 0 "a mid-batch decline does not abort the batch"
  assert_eq "$(rev_in "$A_SLOT/rev.git")" "$A_OLD" "declined repo keeps its old pin"
  assert_eq "$(rev_in "$B_SLOT/rev.git")" "$(bgit "$REPO_B" rev-parse 'HEAD^{commit}')" "later repo still approved"
  assert_contains "$OUT" "1 approved, 1 declined, 0 already pinned" "summary counts the decline"

  # Already-pinned repos are counted, never re-asked: catch repo A up, then
  # run the batch again -- both at their pins, no answer is consumed.
  ANS='
y
'
  run_pinned review "$REPO_A"
  assert_exit "$RC" 0 "catch-up review of the declined repo"
  ANS=""
  run_pinned review "$REPO_A" "$REPO_B"
  assert_exit "$RC" 0 "an all-pinned batch exits 0"
  assert_contains "$OUT" "0 approved, 0 declined, 2 already pinned" "summary counts already-pinned repos"

  # SINGLE-repo contract unchanged: already-pinned exits 0 with no summary
  # line; a decline still exits 2.
  ANS=""
  run_pinned review "$REPO_A"
  assert_exit "$RC" 0 "single already-pinned repo still exits 0"
  assert_missing "$OUT" "declined," "single-repo review prints no batch summary"
  printf 'a3\n' > "$REPO_A/f"; bgit "$REPO_A" commit -q -am a3
  ANS='
n
'
  run_pinned review "$REPO_A"
  assert_exit "$RC" 2 "a single-repo decline still exits 2"
  assert_contains "$OUT" "aborted; pin unchanged" "single decline keeps its message"

  # `n` at the diff gate declines WITHOUT opening the pager: pin unchanged,
  # exit as a decline, and the confirm is never reached -- approving a repo
  # without its diff stays impossible.
  A_PRE="$(rev_in "$A_SLOT/rev.git")"
  ANS='n
'
  run_pinned review "$REPO_A"
  assert_exit "$RC" 2 "a single-repo gate skip exits 2 like a decline"
  assert_contains "$OUT" "n skip" "the gate line offers the skip"
  assert_contains "$OUT" "skipped; pin unchanged" "the skip names its outcome"
  assert_eq "$(rev_in "$A_SLOT/rev.git")" "$A_PRE" "a gate skip moves no pin"
  assert_missing "$OUT" "(from object store)" "the diff never opened"
  assert_missing "$OUT" "? [y/N]" "the confirm was never offered"

  # In a batch the skip is the decline's twin: the skipped repo keeps its
  # pin and the batch moves on (repo B, already at its pin, still counted).
  ANS='n
'
  run_pinned review "$REPO_A" "$REPO_B"
  assert_exit "$RC" 0 "a mid-batch gate skip does not abort the batch"
  assert_eq "$(rev_in "$A_SLOT/rev.git")" "$A_PRE" "the skipped repo keeps its old pin"
  assert_contains "$OUT" "0 approved, 1 declined, 1 already pinned" "the skip counts as declined"

  # Selector and evidence flags bind to one repo; a batch refuses them.
  ANS=""
  run_pinned review "$REPO_A" "$REPO_B" --tag v1
  assert_exit "$RC" 1 "--tag with two repos is refused"
  assert_contains "$OUT" "bind to one repo" "the refusal names the rule"
  ANS=""
  run_pinned review "$REPO_A" "$REPO_B" --trust
  assert_exit "$RC" 1 "--trust with two repos is refused"
fi

# ---------------------------------------------------------------------------
say "S8d: per-commit diffstat in the commits-since listing"
# ---------------------------------------------------------------------------
# The listing is orientation a trust decision is read against, so the counts
# are asserted EXACTLY, alignment included: the hash column is stripped
# (%h picks its own length) and the rest is compared as one block.
if [ "$GIT_OK" -eq 1 ]; then
  REPO_D="$FIX/statfix"
  mkdir -p "$REPO_D"
  bgit "$REPO_D" init -q
  printf 'l1\nl2\nl3\n' > "$REPO_D/a.txt"
  bgit "$REPO_D" add a.txt; bgit "$REPO_D" commit -q -m "d1 base"
  D_SLOT="$(slot_of "$REPO_D")"
  ANS='
y
'
  run_pinned review "$REPO_D"
  assert_exit "$RC" 0 "diffstat fixture pins its base commit"
  D_PIN="$(rev_in "$D_SLOT/rev.git")"

  # Known counts, newest last: 2 files/+3/-0, then a side branch (1/+4/-0),
  # a rewrite on main (1/+1/-1), the merge (no per-commit diff), and a
  # binary add (1 file, no line counts).
  printf 'l4\n' >> "$REPO_D/a.txt"
  printf 'b1\nb2\n' > "$REPO_D/b.txt"
  bgit "$REPO_D" add a.txt b.txt; bgit "$REPO_D" commit -q -m "d2 two files"
  bgit "$REPO_D" checkout -q -b side
  printf 'c1\nc2\nc3\nc4\n' > "$REPO_D/c.txt"
  bgit "$REPO_D" add c.txt; bgit "$REPO_D" commit -q -m "d3 side"
  bgit "$REPO_D" checkout -q main
  printf 'l1\nl2\nCHANGED\nl4\n' > "$REPO_D/a.txt"
  bgit "$REPO_D" commit -q -am "d4 main"
  bgit "$REPO_D" merge -q --no-ff -m "d5 merge side" side
  printf 'bin\000data\n' > "$REPO_D/d.bin"
  bgit "$REPO_D" add d.bin; bgit "$REPO_D" commit -q -m "d6 binary"
  D_HEAD="$(bgit "$REPO_D" rev-parse 'HEAD^{commit}')"

  ANS='
y
'
  run_pinned review "$REPO_D"
  assert_exit "$RC" 0 "review over the diffstat range exits 0"
  assert_eq "$(rev_in "$D_SLOT/rev.git")" "$D_HEAD" "the range was approved"

  # The block is everything between the listing header and its closing
  # rule; the hash column varies in width, so it is dropped.
  D_LINES="$(awk '/^--- commits since last approval ---$/ { f = 1; next }
                  /^--- end of listing: / { f = 0 } f' "$OUT" | sed 's/^[0-9a-f]*  //')"
  assert_eq "$D_LINES" '2 files  +3 -0  d2 two files
1 file   +4 -0  d3 side
1 file   +1 -1  d4 main
-         -  -  d5 merge side
1 file   +0 -0  d6 binary' "the ceremony lists chronologically, aligned and pluralized"
  # The count right-aligns in its own digit column and the noun left-aligns
  # beside it: the singular "file" must not drag its digit out of the column.
  assert_contains "$OUT" ' 1 file   +0' "singular count sits in the digit column, noun flush left"
  # A closing rule counts the rows, so whatever the ceremony prints next can
  # never sit beside a subject.
  assert_contains "$OUT" '--- end of listing: 5 commits ---' "the listing closes with a rule that counts its commits"

  # The pre-sudo preview is unreachable from the stub (its elevation gate is
  # sed'd to `if false`), and it differs from the ceremony only by the
  # indent argument -- so the shared helper is driven directly for it.
  RC=0
  repo="$REPO_D" "$LIVE_PROBE" print_commit_range "$D_PIN" "$D_HEAD" '  ' >"$OUT" 2>"$ERRF" || RC=$?
  assert_exit "$RC" 0 "the preview form of the listing exits 0"
  assert_contains "$OUT" '2 files  +3 -0  d2 two files' "the preview shows the same enriched line"
  assert_eq "$(grep -cE '^  [0-9a-f]+  ' "$OUT")" 5 "the preview indents every row by its prefix"

  # A merge inside the range must not poison its neighbors' counts: the
  # placeholder row is the only one without numbers.
  assert_eq "$(grep -cE '^ *[0-9a-f]+ +-( +-)+  ' "$OUT")" 1 "exactly one placeholder row (the merge)"

  # A commit subject is text the attacker writes, and it prints unpaged, just
  # above the verdicts the ceremony's y/N is read against: an ESC[1A ESC[2K
  # inside one erases the line above it. No ESC byte may reach any display,
  # and none may vanish either: each control byte shows as its escape.
  ESC="$(printf '\033')"
  printf 'e1\n' > "$REPO_D/e.txt"
  bgit "$REPO_D" add e.txt
  bgit "$REPO_D" commit -q -m "$(printf 'd7 %s[1A%s[2K erased' "$ESC" "$ESC")"
  ANS='
y
'
  run_pinned review "$REPO_D"
  assert_exit "$RC" 0 "review over an escape-carrying subject exits 0"
  if LC_ALL=C grep -qF -e "$ESC" "$OUT"; then
    fail "no ESC byte reaches the ceremony display"
  else
    ok "no ESC byte reaches the ceremony display"
  fi
  assert_contains "$OUT" "d7 ${BS}u{1B}[1A${BS}u{1B}[2K erased" \
    "the subject reads with each control byte shown as its escape"

  # NO WRAPPING. A subject is never capped, padded or folded by pinned: it
  # ends its row, and a terminal narrower than it soft-wraps it there. The
  # aligned block prints BEFORE the subject, so a multi-byte character in one
  # cannot move the columns. A subject far wider than any terminal still
  # prints on ONE line, whole.
  D_LONG='d8 a subject that runs well past sixty characters, with an em dash - and a section sign S'
  D_LONG="${D_LONG/- and/$(printf '\342\200\224') and}"
  D_LONG="${D_LONG/sign S/sign $(printf '\302\247')}"
  D_LONG="$D_LONG $(awk 'BEGIN { s = ""; while (length(s) < 400) s = s "word "; printf "%s", s }')end"
  printf 'f1\n' > "$REPO_D/f.txt"
  bgit "$REPO_D" add f.txt
  bgit "$REPO_D" commit -q -m "$D_LONG"
  D_LONGC="$(bgit "$REPO_D" rev-parse 'HEAD^{commit}')"
  RC=0
  repo="$REPO_D" "$LIVE_PROBE" print_commit_range "$D_PIN" "$D_LONGC" '' >"$OUT" 2>"$ERRF" || RC=$?
  assert_exit "$RC" 0 "the listing exits 0 over a long multi-byte subject"
  assert_contains "$OUT" "1 file   +1 -0  $D_LONG" "a 500-column subject prints whole on its row, columns intact"
  assert_eq "$(grep -c 'd8 a subject' "$OUT")" 1 "and on exactly one line"
  assert_eq "$(grep -c '^ ' "$OUT" || true)" 0 "nothing wraps: every line opens a row"
  assert_missing  "$OUT" '...' "no subject is truncated"
  # Nothing in pinned asks the terminal how wide it is any more.
  assert_eq "$(grep -cE 'listing_width|stty size|tput cols|COLUMNS' "$SRC")" 0 \
    "no width is read to wrap or truncate third-party text"

  # NO BODIES BY DEFAULT. The counts and the diff below are what the
  # decision rests on; a body is prose its author wrote, and it prints only
  # when the reviewer asks for it.
  printf 'g1\n' > "$REPO_D/g.txt"
  bgit "$REPO_D" add g.txt
  bgit "$REPO_D" commit -q -m "d9 subject line" -m "why this commit exists"
  D_BODYC="$(bgit "$REPO_D" rev-parse 'HEAD^{commit}')"
  RC=0
  repo="$REPO_D" "$LIVE_PROBE" print_commit_range "$D_PIN" "$D_BODYC" '' >"$OUT" 2>"$ERRF" || RC=$?
  assert_exit "$RC" 0 "the listing exits 0 over a commit carrying a body"
  assert_contains "$OUT" '  d9 subject line' "the subject of the bodied commit prints"
  assert_missing "$OUT" 'why this commit exists' "the body does not print"
  assert_eq "$(grep -c '^ ' "$OUT" || true)" 0 "one line per commit, body or not"

  # A BODY IS TEXT WHOEVER WROTE THE COMMIT CHOSE, and under --messages it
  # prints unpaged above the ceremony's verdicts. A body that plants the
  # block sentinel must not fabricate a row of its own -- a hash, a subject
  # and a file count belonging to no commit. The sentinel carries a per-run
  # nonce, so a planted one can never match, and the planted bytes print as
  # what they are: body text, each control byte shown as its escape.
  printf 'h1\n' > "$REPO_D/h.txt"
  bgit "$REPO_D" add h.txt
  bgit "$REPO_D" commit -q -m "d10 forged sentinel" \
    -m "$(printf '\001deadbeefcafe\002cafed00d\002FORGED SUBJECT')"
  D_FORGEC="$(bgit "$REPO_D" rev-parse 'HEAD^{commit}')"
  # The row count is the range's own commit count -- a fabricated row would
  # be one more, a swallowed commit one fewer.
  D_ROWS="$(bgit "$REPO_D" rev-list --count "$D_PIN..$D_FORGEC")"
  RC=0
  repo="$REPO_D" "$LIVE_PROBE" print_commit_range "$D_PIN" "$D_FORGEC" '' messages \
    >"$OUT" 2>"$ERRF" || RC=$?
  assert_exit "$RC" 0 "the listing exits 0 with --messages over a planted sentinel"
  assert_eq "$(grep -cE '^[0-9a-f]+  ' "$OUT")" "$D_ROWS" \
    "the planted sentinel opens no row of its own"
  assert_contains "$OUT" 'FORGED SUBJECT' "the planted text prints as body, where it belongs"
  D_FORGED="${BS}u{1}deadbeefcafe${BS}u{2}cafed00d${BS}u{2}FORGED SUBJECT"
  assert_eq "$(grep -cxF -e "$D_FORGED" "$OUT" || true)" 1 \
    "the planted bytes print as one body line, control bytes escaped"
  # The body sits at column zero, as its author laid it out, and ONE blank
  # line closes it before the next commit's row.
  D_BLOCK="$(awk '/  d9 subject line$/ { f = 1 }
                  f { print }
                  /  d10 forged sentinel$/ { exit }' "$OUT" | sed 's/^[0-9a-f]*  //')"
  assert_eq "$D_BLOCK" '1 file   +1 -0  d9 subject line
why this commit exists

1 file   +1 -0  d10 forged sentinel' "the body prints at column zero, closed by one blank line"
  # The last body in a listing ends it, right above the closing rule: no
  # blank line between them.
  assert_eq "$(tail -n 2 "$OUT" | head -n 1)" "$D_FORGED" \
    "the listing's last body sits directly above its closing rule"
  assert_eq "$(tail -n 1 "$OUT")" "--- end of listing: $D_ROWS commits ---" \
    "and the rule is the listing's last line"

  # Subjects only, over the same range: neither body reaches the display,
  # and the rows are the same rows.
  RC=0
  repo="$REPO_D" "$LIVE_PROBE" print_commit_range "$D_PIN" "$D_FORGEC" '' >"$OUT" 2>"$ERRF" || RC=$?
  assert_exit "$RC" 0 "the subject-only listing exits 0 over the same range"
  assert_eq "$(grep -cE '^[0-9a-f]+  ' "$OUT")" "$D_ROWS" "it prints the same rows"
  assert_missing "$OUT" 'FORGED SUBJECT' "no planted text reaches a subject-only listing"
  assert_missing "$OUT" 'why this commit exists' "and no ordinary body either"

  # A BODY IS A DOCUMENT, A SUBJECT A FIELD. A tab in a body is layout and
  # prints raw; a tab in a subject stays escaped. A body whose every line
  # ends CR LF draws each pair as one break, under one dim `CRLF line
  # endings` line in the subject column; a body with mixed endings keeps
  # its carriage returns escaped. --cleanup=verbatim keeps the bytes.
  printf 'k1\n' > "$REPO_D/k.txt"
  bgit "$REPO_D" add k.txt
  bgit "$REPO_D" commit -q --cleanup=verbatim -F <(printf 'd11 tab body\n\nkey:\tvalue\n\tindented\n')
  printf 'l1\n' > "$REPO_D/l.txt"
  bgit "$REPO_D" add l.txt
  bgit "$REPO_D" commit -q --cleanup=verbatim -F <(printf 'd12 subject\twith a tab\n')
  printf 'm1\n' > "$REPO_D/m.txt"
  bgit "$REPO_D" add m.txt
  bgit "$REPO_D" commit -q --cleanup=verbatim -F <(printf 'd13 crlf body\r\n\r\nfirst\tline\r\n\r\nsecond line\r\n')
  printf 'n1\n' > "$REPO_D/n.txt"
  bgit "$REPO_D" add n.txt
  bgit "$REPO_D" commit -q --cleanup=verbatim -F <(printf 'd14 mixed body\n\nline one\r\nline two\n')
  D_DOCC="$(bgit "$REPO_D" rev-parse 'HEAD^{commit}')"
  RC=0
  repo="$REPO_D" "$LIVE_PROBE" print_commit_range "$D_FORGEC" "$D_DOCC" '' messages \
    >"$OUT" 2>"$ERRF" || RC=$?
  assert_exit "$RC" 0 "the listing exits 0 over bodies with tabs and CRs"
  assert_line "$OUT" "key:	value" "a tab inside a body line is layout, printed raw"
  assert_line "$OUT" "	indented" "and so is a tab that indents a body line"
  assert_contains "$OUT" "  d12 subject${BS}u{9}with a tab" "a tab in a subject stays escaped"
  D_ROWLEN="$(grep -E '^[0-9a-f]+  .*  d13 crlf body$' "$OUT" | sed 's/d13 crlf body$//' | awk '{ print length($0) }')"
  assert_eq "$(next_line "$OUT" "$(grep -E '  d13 crlf body$' "$OUT")")" \
    "$(printf '%*s' "$D_ROWLEN" '')CRLF line endings" \
    "a CRLF body is stated once, on a line under its row in the subject column"
  assert_line "$OUT" "first	line" "each CR LF in it draws as a plain break"
  assert_line "$OUT" "second line" "with nothing escaped at the line ends"
  assert_eq "$(grep -c 'CRLF line endings' "$OUT")" 1 "the statement is made once, for that body only"
  assert_line "$OUT" "line one${BS}u{D}" "a body with mixed endings keeps its carriage return escaped"
  assert_line "$OUT" "line two" "beside its plain line"

  # End to end: the flag rides the ceremony, not just the helper.
  ANS='
y
'
  run_pinned review "$REPO_D" --messages
  assert_exit "$RC" 0 "review --messages exits 0"
  assert_contains "$OUT" 'why this commit exists' "the ceremony listing carries the body"

  # ONE REFUSAL: a file ceremony lists no commits, so the flag would
  # silently do nothing. Root-side (the authority) and pre-sudo (which only
  # saves the authentication) refuse the same combination.
  ANS=""
  run_pinned review --file "$REPO_D/a.txt" --messages
  assert_exit "$RC" 1 "--messages with --file is refused"
  assert_contains "$OUT" "--file is its own ceremony" "the refusal names the ceremony"
  ANS=""
  run_preview review --file "$REPO_D/a.txt" --messages
  assert_exit "$RC" 1 "--messages with --file is refused pre-sudo too"
  assert_contains "$OUT" "--messages does not combine with it" \
    "the pre-sudo refusal names the flag"
else
  skip "S8d" "no git fixture"
fi

# ---------------------------------------------------------------------------
say "S8e: approve --step (per-commit staged approval)"
# ---------------------------------------------------------------------------
# The walk's contract is that every yes leaves a COHERENT record: the pin
# advances one commit at a time, so a stop midway rests it at the last commit
# actually read. Each case below re-seeds the pin at the base commit and drives
# the whole walk from $ANS.
#
# The pre-sudo preview's mirrored refusals are NOT reachable here (the
# elevation gate is sed'd to `if false`) -- the same gap the header records for
# the preview as a whole. The root-side refusals, which are the authoritative
# ones, are all covered.
if [ "$GIT_OK" -eq 1 ]; then
  REPO_E="$FIX/stepfix"
  mkdir -p "$REPO_E"
  bgit "$REPO_E" init -q
  printf 'b1\nb2\nb3\n' > "$REPO_E/base.txt"
  bgit "$REPO_E" add base.txt; bgit "$REPO_E" commit -q -m "e0 base"
  E_BASE="$(bgit "$REPO_E" rev-parse 'HEAD^{commit}')"
  E_SLOT="$(slot_of "$REPO_E")"

  # Three commits with distinct, greppable content. Known counts over the
  # whole range: base.txt +1 -1, e1.txt +1, e2.txt +2, e3.txt +1
  # -> 4 files, +5, -1.
  printf 'E1LINE\n' > "$REPO_E/e1.txt"
  bgit "$REPO_E" add e1.txt; bgit "$REPO_E" commit -q -m "e1 first"
  E_C1="$(bgit "$REPO_E" rev-parse 'HEAD^{commit}')"
  printf 'E2LINE\nE2MORE\n' > "$REPO_E/e2.txt"
  printf 'b1\nE2EDIT\nb3\n' > "$REPO_E/base.txt"
  bgit "$REPO_E" add e2.txt base.txt; bgit "$REPO_E" commit -q -m "e2 second"
  E_C2="$(bgit "$REPO_E" rev-parse 'HEAD^{commit}')"
  printf 'E3LINE\n' > "$REPO_E/e3.txt"
  bgit "$REPO_E" add e3.txt; bgit "$REPO_E" commit -q -m "e3 third"
  E_HEAD="$(bgit "$REPO_E" rev-parse 'HEAD^{commit}')"

  # --- three yeses: the pin lands on HEAD, one step per commit -------------
  seed_rev "$REPO_E" "$E_BASE"
  ANS='
y

y

y
'
  run_pinned review "$REPO_E" --step
  assert_exit "$RC" 0 "a fully approved walk exits 0"
  assert_eq "$(rev_in "$E_SLOT/rev.git")" "$E_HEAD" "three yeses walk the pin to HEAD"
  assert_contains "$OUT" "--- step 1/3 ---" "the walk numbers its steps"
  assert_contains "$OUT" "--- step 3/3 ---" "the walk reaches the last step"
  assert_contains "$OUT" "approved 3 of 3 commits" "the summary counts every step"
  assert_eq "$(grep -c '✓ pin advanced:' "$OUT")" 3 "every yes confirms an advanced pin"

  # Each step shows ONLY its own commit: step 2 carries e2's content and
  # neither e1's (already approved) nor e3's (not yet offered).
  awk '/^--- step 2\/3 ---$/ { f = 1; next } /^--- step 3\/3 ---$/ { f = 0 } f' \
    "$OUT" > "$FIX/step2"
  assert_contains "$FIX/step2" "E2LINE" "step 2 shows its own commit's content"
  assert_contains "$FIX/step2" "E2EDIT" "step 2 shows its own commit's edits"
  assert_missing  "$FIX/step2" "E3LINE" "step 2 does not leak the next commit"
  assert_missing  "$FIX/step2" "E1LINE" "step 2 does not repeat the approved commit"
  assert_eq "$(grep -c -- '^--- end of diff: ' "$OUT")" 3 "every step's diff leaves its own closing rule"

  # The closing aggregate is the composition-risk mitigation: the whole
  # sitting's totals, exactly.
  assert_contains "$OUT" "total: 4 files +5 -1" "the summary totals the approved range"
  assert_missing  "$OUT" "remaining:" "a completed walk has nothing remaining"
  assert_missing  "$OUT" "✓ approved:" "the walk replaces the single-approval line"

  # --- yes then no: the pin rests where reading stopped --------------------
  seed_rev "$REPO_E" "$E_BASE"
  ANS='
y

n
'
  run_pinned review "$REPO_E" --step
  assert_exit "$RC" 0 "a partial walk still exits 0 (the pin did advance)"
  assert_eq "$(rev_in "$E_SLOT/rev.git")" "$E_C1" "the pin rests at the last approved commit"
  assert_contains "$OUT" "approved 1 of 3 commits" "the summary counts the partial walk"
  assert_contains "$OUT" "remaining: 2 commits" "the summary names what is left"
  assert_contains "$OUT" "total: 1 file +1 -0" "the aggregate covers only the approved range, singular"
  assert_missing  "$OUT" "--- step 3/3 ---" "a decline stops the walk instead of skipping"

  # --- two yeses then no: the singular remainder reads as one --------------
  seed_rev "$REPO_E" "$E_BASE"
  ANS='
y

y

n
'
  run_pinned review "$REPO_E" --step
  assert_exit "$RC" 0 "a two-step walk exits 0"
  assert_contains "$OUT" "approved 2 of 3 commits" "the summary counts both steps"
  assert_contains "$OUT" "remaining: 1 commit " "one leftover commit is singular"
  assert_missing  "$OUT" "remaining: 1 commits" "and never plural"

  # --- a first no: nothing changes, exit 2 (the single-repo contract) ------
  seed_rev "$REPO_E" "$E_BASE"
  ANS='
n
'
  run_pinned review "$REPO_E" --step
  assert_exit "$RC" 2 "a walk that approves nothing exits 2"
  assert_eq "$(rev_in "$E_SLOT/rev.git")" "$E_BASE" "a declined walk leaves the pin alone"
  assert_contains "$OUT" "approved 0 of 3 commits" "the summary reports an empty walk"
  assert_contains "$OUT" "pin unchanged" "the summary says the pin did not move"
  assert_missing  "$OUT" "total:" "no aggregate for a walk that approved nothing"

  # --- `n` at a step's gate: the walk stops before the diff opens ----------
  # Same stop-the-walk contract as a decline at the confirm -- commits
  # advance linearly, so there is no skipping past an unreviewed one --
  # but the skipped step's diff is never shown at all.
  seed_rev "$REPO_E" "$E_BASE"
  ANS='
y
n
'
  run_pinned review "$REPO_E" --step
  assert_exit "$RC" 0 "a skip after one yes still exits 0 (the pin did advance)"
  assert_eq "$(rev_in "$E_SLOT/rev.git")" "$E_C1" "the pin rests at the last approved commit"
  assert_contains "$OUT" "skipped; the walk stops here" "the skip names its outcome"
  assert_contains "$OUT" "approved 1 of 3 commits" "the summary counts the walk up to the skip"
  assert_missing  "$OUT" "E2LINE" "the skipped step's diff never opened"
  assert_missing  "$OUT" "--- step 3/3 ---" "a gate skip stops the walk like a decline"

  # --- a stepped yes clears a declared release name ------------------------
  seed_rev "$REPO_E" "$E_BASE"
  printf 'v1\n' > "$E_SLOT/release"
  ANS='
y

n
'
  run_pinned review "$REPO_E" --step
  assert_exit "$RC" 0 "a stepped review over a tag-declared slot exits 0"
  assert_absent "$E_SLOT/release" "a stepped yes clears the declared tag"

  # --- --tag moves the endpoint: the walk ends at the tag's commit ---------
  # The name is declared only when the walk actually approves that commit;
  # the commit past the tag (e3) must never be offered.
  bgit "$REPO_E" tag v9 "$E_C2"
  seed_rev "$REPO_E" "$E_BASE"
  ANS='
y

y
'
  run_pinned review "$REPO_E" --step --tag v9
  assert_exit "$RC" 0 "a stepped walk to a tag exits 0"
  assert_eq "$(rev_in "$E_SLOT/rev.git")" "$E_C2" "the pin rests at the tag's commit, not HEAD"
  assert_eq "$(cat "$E_SLOT/release")" "v9" "reaching the endpoint declares the name"
  assert_contains "$OUT" "approved 2 of 2 commits" "the walk is exactly pin..tag"
  assert_missing  "$OUT" "E3LINE" "the commit past the tag is never offered"

  # Stopping early leaves the slot rev-only and says so.
  seed_rev "$REPO_E" "$E_BASE"
  ANS='
y

n
'
  run_pinned review "$REPO_E" --step --tag v9
  assert_exit "$RC" 0 "an early stop below the tag still exits 0"
  assert_eq "$(rev_in "$E_SLOT/rev.git")" "$E_C1" "the pin rests where reading stopped"
  assert_absent "$E_SLOT/release" "an unreached name is not declared"
  assert_contains "$OUT" "the slot stays rev-only; the walk did not reach the declared name v9" \
    "the summary says the name was not declared"

  # --- refusals (root-side: the authoritative half) ------------------------
  seed_rev "$REPO_E" "$E_BASE"
  ANS=""
  run_pinned review "$REPO_E" --step --trust
  assert_exit "$RC" 1 "--step with --trust is refused"
  assert_contains "$OUT" "--trust skips review" "the refusal names the contradiction"
  ANS=""
  run_pinned review "$REPO_E" --step --signed-tag v1
  assert_exit "$RC" 1 "--step with --signed-tag is refused"
  assert_contains "$OUT" "signature evidence has no per-commit reading" "the refusal names the reason"
  ANS=""
  run_pinned review "$REPO_E" "$REPO_A" --step
  assert_exit "$RC" 1 "--step with two repos is refused"
  assert_contains "$OUT" "bind to one repo" "the refusal names the one-repo rule"
  ANS=""
  run_pinned review --file "$SUB/a.conf" --step
  assert_exit "$RC" 1 "--step with --file is refused"
  assert_contains "$OUT" "its own ceremony" "the refusal names the file ceremony"

  # A first approval has no pin to step from.
  REPO_F="$FIX/stepfix-new"
  mkdir -p "$REPO_F"
  bgit "$REPO_F" init -q; printf 'f1\n' > "$REPO_F/f"; bgit "$REPO_F" add f
  bgit "$REPO_F" commit -q -m f1
  ANS=""
  run_pinned review "$REPO_F" --step
  assert_exit "$RC" 1 "--step on a never-approved repo is refused"
  assert_contains "$OUT" "review without --step" "the refusal points at the plain ceremony"
  assert_absent "$(slot_of "$REPO_F")/rev.git" "the refused walk recorded nothing"

  # The pin ahead of HEAD (reversed history) has no commits to walk. The
  # ancestry floor (S8f) now refuses that endpoint before the walk is
  # entered, so the refusal a reviewer meets is the lattice's -- naming the
  # class and the flag that would declare it. --step's own "not behind HEAD"
  # message stays in the script as the walk's internal belt-and-braces.
  seed_rev "$REPO_E" "$E_HEAD"
  bgit "$REPO_E" branch -q back "$E_C2"
  bgit "$REPO_E" checkout -q back
  ANS=""
  run_pinned review "$REPO_E" --step
  assert_exit "$RC" 1 "a pin that is not behind HEAD refuses the walk"
  assert_contains "$OUT" "is backward of the pin" "the refusal names the class"
  assert_eq "$(rev_in "$E_SLOT/rev.git")" "$E_HEAD" "the refused walk left the pin alone"
  bgit "$REPO_E" checkout -q main
else
  skip "S8e" "no git fixture"
fi

# ---------------------------------------------------------------------------
say "S8f: the ancestry lattice (forward / backward / diverged)"
# ---------------------------------------------------------------------------
# Ordering is ancestry over the commit graph, never a version string. The
# ceremony classifies the candidate against the pin and refuses anything but
# a forward move unless the human DECLARES the relationship -- and a
# declaration that does not match reality is refused too, naming the class
# that actually holds. Every fixture below builds real ancestry: reset
# --hard for a backward checkout, a branch off an earlier commit for a
# diverged one.
#
# The pre-sudo preview mirrors these refusals, but its elevation gate is
# sed'd to `if false` here -- the same documented gap S8e records. The
# root-side checks are the authoritative half and are all covered.
if [ "$GIT_OK" -eq 1 ]; then
  REPO_G="$FIX/latticefix"
  mkdir -p "$REPO_G"
  bgit "$REPO_G" init -q
  printf 'g0\n' > "$REPO_G/g.txt"
  bgit "$REPO_G" add g.txt; bgit "$REPO_G" commit -q -m "g0 base"
  G_BASE="$(bgit "$REPO_G" rev-parse 'HEAD^{commit}')"
  printf 'G1LINE\n' > "$REPO_G/g1.txt"
  bgit "$REPO_G" add g1.txt; bgit "$REPO_G" commit -q -m "g1 first"
  G_C1="$(bgit "$REPO_G" rev-parse 'HEAD^{commit}')"
  printf 'G2LINE\n' > "$REPO_G/g2.txt"
  bgit "$REPO_G" add g2.txt; bgit "$REPO_G" commit -q -m "g2 second"
  G_C2="$(bgit "$REPO_G" rev-parse 'HEAD^{commit}')"
  # A side line off g1: same repo, different history from g2 on.
  bgit "$REPO_G" checkout -q -b side "$G_C1"
  printf 'GXLINE\n' > "$REPO_G/x.txt"
  bgit "$REPO_G" add x.txt; bgit "$REPO_G" commit -q -m "gx side"
  G_X="$(bgit "$REPO_G" rev-parse 'HEAD^{commit}')"
  bgit "$REPO_G" checkout -q main
  G_SLOT="$(slot_of "$REPO_G")"

  # --- the class itself, straight from the helper ---------------------------
  repo="$REPO_G" run_live_probe ancestry_class "$G_BASE" "$G_C2"
  assert_eq "$POUT" forward "a descendant of the pin is forward"
  repo="$REPO_G" run_live_probe ancestry_class "$G_C2" "$G_BASE"
  assert_eq "$POUT" backward "an ancestor of the pin is backward"
  repo="$REPO_G" run_live_probe ancestry_class "$G_C2" "$G_X"
  assert_eq "$POUT" diverged "a side line is diverged"
  repo="$REPO_G" run_live_probe ancestry_class "$G_C2" "$G_C2"
  assert_eq "$POUT" equal "the same rev is equal"

  # --- forward is untouched: no alarm, the ordinary listing -----------------
  seed_rev "$REPO_G" "$G_BASE"
  ANS='
y
'
  run_pinned review "$REPO_G"
  assert_exit "$RC" 0 "a forward review is unchanged by the lattice"
  assert_eq "$(rev_in "$G_SLOT/rev.git")" "$G_C2" "the forward pin moved to HEAD"
  assert_contains "$OUT" "--- commits since last approval ---" "forward keeps the ordinary listing"
  assert_missing "$OUT" "!!!" "a forward move raises no alarm"
  assert_contains "$OUT" "range:      ${G_BASE:0:10}..${G_C2:0:10} (2 commits)" \
    "a forward gate sizes the delta in commits, on its range row"
  assert_eq "$(lines_before "$OUT" "review this range;" 2)" \
    "repo:       $REPO_G|range:      ${G_BASE:0:10}..${G_C2:0:10} (2 commits)|" \
    "the gate stands under the repo: and range: rows"
  assert_contains "$OUT" "review this range; Enter open · n skip" "and names its object by the row's label"
  assert_contains "$OUT" "--- diff (from object store) ---" "the section rule holds no value"
  assert_eq "$(lines_before "$OUT" "approve this candidate?" 2)" \
    "repo:       $REPO_G|candidate:  $G_C2|" \
    "the question stands under the repo and the candidate it approves"
  assert_contains "$OUT" "approve this candidate? [y/N]" "and names its object by the row's label"
  assert_missing "$OUT" "${REPO_G##*/}? [y/N]" "no name sits in the question"
  assert_contains "$OUT" "repo:       $REPO_G" "the repo row is the path alone, the name last"
  assert_contains "$OUT" "--- end of diff: 2 files +2 -0 ---" "the paged diff leaves a closing rule with its totals"

  # A declaration on a forward candidate overrides nothing.
  seed_rev "$REPO_G" "$G_BASE"
  ANS=""
  run_pinned review "$REPO_G" --backward
  assert_exit "$RC" 1 "--backward on a forward candidate is refused"
  assert_contains "$OUT" "nothing to override" "the refusal says there is nothing to override"
  assert_eq "$(rev_in "$G_SLOT/rev.git")" "$G_BASE" "the refused ceremony left the pin alone"

  # An already-pinned repo short-circuits BEFORE the lattice: equal is a
  # no-op, and a declaration cannot make a no-op into a ceremony.
  seed_rev "$REPO_G" "$G_C2"
  ANS=""
  run_pinned review "$REPO_G" --backward
  assert_exit "$RC" 0 "an equal candidate still short-circuits"
  assert_contains "$OUT" "already pinned" "equal takes the already-pinned path"

  # --- backward: the checkout sits behind its pin ---------------------------
  bgit "$REPO_G" reset --hard -q "$G_C1"
  seed_rev "$REPO_G" "$G_C2"
  ANS='y
'
  run_pinned review "$REPO_G"
  assert_exit "$RC" 1 "an undeclared backward candidate is refused"
  assert_contains "$OUT" "is backward of the pin" "the refusal names the class"
  assert_contains "$OUT" "un-approved" "the refusal says what a backward move does"
  assert_contains "$OUT" "--backward" "the refusal names the flag that declares it"
  assert_eq "$(rev_in "$G_SLOT/rev.git")" "$G_C2" "an undeclared backward move records nothing"

  ANS=""
  run_pinned review "$REPO_G" --diverged
  assert_exit "$RC" 1 "a mismatched declaration is refused"
  assert_contains "$OUT" "--diverged declared, but the candidate is backward" \
    "the refusal names the class that actually holds"

  ANS='
y
'
  run_pinned review "$REPO_G" --backward
  assert_exit "$RC" 0 "a declared backward move proceeds"
  assert_eq "$(rev_in "$G_SLOT/rev.git")" "$G_C1" "the declared backward move recorded the pin"
  assert_contains "$OUT" "!!! BACKWARD:" "the ceremony raises the backward alarm"
  assert_contains "$OUT" "--- commits being un-approved ---" "the display names the reversed range"
  assert_contains "$OUT" "range:      ${G_C2:0:10}..${G_C1:0:10} (1 commit un-approved)" \
    "a backward gate sizes what it un-approves"
  assert_contains "$OUT" "g2 second" "the un-approved commit is listed"
  assert_contains "$OUT" "--- diff " "the honest diff of the move still runs"
  # VERDICT POSITION: third-party text proves nothing by where it sits, so
  # the alarm prints after the last of it -- below the listing's and the
  # diff's closing rules -- and directly above the question.
  assert_before "$OUT" "g2 second" "--- end of listing: 1 commit ---" "the listing closes with its rule"
  assert_before "$OUT" "--- end of diff: " "!!! BACKWARD:" "the backward alarm prints below the diff's closing rule"
  assert_before "$OUT" "!!! BACKWARD:" "approve " "and above the question"
  assert_eq "$(lines_before "$OUT" "approve this candidate?" 5 | cut -d'|' -f1-2)" \
    "repo:       $REPO_G|candidate:  $G_C1" \
    "the rows come first, then the alarm"
  assert_before "$OUT" "candidate:  $G_C1" "!!! BACKWARD:" "the alarm sits between the rows and the question"
  assert_contains "$OUT" "!!! BACKWARD: ${G_C2:0:10} → ${G_C1:0:10}" "the alarm draws the move with an arrow"
  G_AL="$(grep -n -m1 '!!! BACKWARD:' "$OUT" | cut -d: -f1)"
  # Ruled off to one column with the arrow counted as one, as Ghostty draws
  # it: all three lines are the same number of characters.
  assert_eq "$(sed -n "${G_AL},$((G_AL + 2))p" "$OUT" | perl -CS -nle 'print length' | sort -u | wc -l | tr -d ' ')" 1 \
    "the alarm lines rule off at one column, the arrow counted as one"
  assert_eq "$(tail -n +"$G_AL" "$OUT" | grep -cE '^(--- |[0-9a-f]{7,}  )' || true)" 0 \
    "no listing row or section follows the alarm"

  # A declined backward ceremony is an ordinary decline.
  seed_rev "$REPO_G" "$G_C2"
  ANS='
n
'
  run_pinned review "$REPO_G" --backward
  assert_exit "$RC" 2 "a declined backward ceremony exits 2"
  assert_eq "$(rev_in "$G_SLOT/rev.git")" "$G_C2" "the declined ceremony left the pin alone"

  # --- diverged: the checkout left the pinned line --------------------------
  bgit "$REPO_G" reset --hard -q "$G_C2"
  bgit "$REPO_G" checkout -q side
  seed_rev "$REPO_G" "$G_C2"
  ANS='y
'
  run_pinned review "$REPO_G"
  assert_exit "$RC" 1 "an undeclared diverged candidate is refused"
  assert_contains "$OUT" "has diverged from the pin" "the refusal names the class"
  assert_contains "$OUT" "--diverged" "the refusal names the flag that declares it"
  assert_eq "$(rev_in "$G_SLOT/rev.git")" "$G_C2" "an undeclared diverged move records nothing"

  ANS=""
  run_pinned review "$REPO_G" --backward
  assert_exit "$RC" 1 "the other mismatched declaration is refused too"
  assert_contains "$OUT" "--backward declared, but the candidate has diverged" \
    "the refusal names the class that actually holds"

  ANS='
y
'
  run_pinned review "$REPO_G" --diverged
  assert_exit "$RC" 0 "a declared diverged move proceeds"
  assert_eq "$(rev_in "$G_SLOT/rev.git")" "$G_X" "the declared diverged move recorded the pin"
  assert_contains "$OUT" "!!! DIVERGED:" "the ceremony raises the diverged alarm"
  assert_contains "$OUT" "ancestor:   $G_C1" "the display names the common ancestor on its ancestor: row"
  assert_contains "$OUT" "that line is being ABANDONED at ancestor ${G_C1:0:10}" \
    "and the alarm names it by the same word"
  assert_missing "$OUT" "merge base" "git's plumbing word appears nowhere"
  assert_contains "$OUT" "commits being un-approved (leaving the pinned line)" \
    "the display names the abandoned range"
  assert_contains "$OUT" "commits arriving on the new line" "the display names the arriving range"
  assert_contains "$OUT" "(1 commit un-approved, 1 arriving)" \
    "a diverged gate sizes both sides of the merge base"
  assert_contains "$OUT" "g2 second" "the abandoned commit is listed"
  assert_contains "$OUT" "gx side" "the arriving commit is listed"
  assert_before "$OUT" "gx side" "!!! DIVERGED:" "the diverged alarm prints after the last listed subject"
  assert_before "$OUT" "--- end of diff: " "!!! DIVERGED:" "below the diff's closing rule"
  assert_before "$OUT" "!!! DIVERGED:" "approve " "and above the question"
  assert_eq "$(grep -c '^--- end of listing: 1 commit ---$' "$OUT")" 2 "each of the two listings closes with its own rule"
  bgit "$REPO_G" checkout -q main

  # --- diverged with no common ancestor: a history rewrite ------------------
  # A root commit carrying C2's tree plus one file: the shape a filter-repo
  # rewrite leaves behind. `pin..candidate` would count the candidate's whole
  # history, so the gate sizes the move by the diff instead.
  bgit "$REPO_G" checkout -q --orphan rewrite "$G_C2"
  printf 'GRLINE\n' > "$REPO_G/r.txt"
  bgit "$REPO_G" add r.txt; bgit "$REPO_G" commit -q -m "gr rewrite root"
  G_R="$(bgit "$REPO_G" rev-parse 'HEAD^{commit}')"
  seed_rev "$REPO_G" "$G_C2"
  ANS='
y
'
  run_pinned review "$REPO_G" --diverged
  assert_exit "$RC" 0 "a declared rootless rewrite proceeds"
  assert_eq "$(rev_in "$G_SLOT/rev.git")" "$G_R" "the rewrite's root commit is pinned"
  assert_contains "$OUT" "no common ancestor in this checkout" "the listing says there is no range"
  assert_contains "$OUT" "(no shared history; 1 file +1 -0)" \
    "the gate sizes an ancestorless move by the diff, not by commits"
  assert_missing "$OUT" "commit) in " "no commit count stands in for the delta"
  assert_contains "$OUT" "--- end of diff: 1 file +1 -0 ---" "the paged diff leaves a closing rule"
  bgit "$REPO_G" checkout -q -f main

  # --- the declarations bind to one repo, and to nothing else ---------------
  seed_rev "$REPO_G" "$G_C2"
  ANS=""
  run_pinned review "$REPO_G" --backward --diverged
  assert_exit "$RC" 1 "two declarations at once are refused"
  assert_contains "$OUT" "declare different relationships" "the refusal names the contradiction"
  ANS=""
  run_pinned review "$REPO_G" --step --backward
  assert_exit "$RC" 1 "a declaration with --step is refused"
  assert_contains "$OUT" "only exist going forward" "the refusal names the walk's direction"
  ANS=""
  run_pinned review "$REPO_G" --trust --backward
  assert_exit "$RC" 1 "a declaration with --trust is refused"
  assert_contains "$OUT" "there is no pin to move --backward from" "the refusal names the vouch"
  ANS=""
  run_pinned review "$REPO_G" "$REPO_A" --backward
  assert_exit "$RC" 1 "a declaration with two repos is refused"
  assert_contains "$OUT" "bind to one repo" "the refusal names the one-repo rule"
  ANS=""
  run_pinned review --file "$SUB/a.conf" --backward
  assert_exit "$RC" 1 "a declaration with --file is refused"
  assert_contains "$OUT" "its own ceremony" "the refusal names the file ceremony"

  # A first approval classifies nothing: there is no pin to move from.
  REPO_I="$FIX/latticefix-new"
  mkdir -p "$REPO_I"
  bgit "$REPO_I" init -q; printf 'i1\n' > "$REPO_I/f"; bgit "$REPO_I" add f
  bgit "$REPO_I" commit -q -m i1
  ANS=""
  run_pinned review "$REPO_I" --diverged
  assert_exit "$RC" 1 "a declaration on a first approval is refused"
  assert_contains "$OUT" "no pin for --diverged to move from" "the refusal names the missing pin"
  assert_absent "$(slot_of "$REPO_I")/rev.git" "the refused first approval recorded nothing"
else
  skip "S8f" "no git fixture"
fi

# ---------------------------------------------------------------------------
say "S8i: the pre-sudo elevation display and its gate"
# ---------------------------------------------------------------------------
# The PREVIEW stub's territory: what review, the record verbs, signer and
# ignorable put on screen before sudo is asked for anything.
#
# THE COMMAND LINE IS THE ASSERTION THAT MATTERS. The prose header over it is
# gone (the argv already opens with `sudo` and the gate already says "as
# root" -- three statements of one fact), but on a host without sudowhat
# nothing root-side reprints the argv before the authentication sheet, so the
# line itself is the only pre-auth disclosure there is. Its disappearance
# would be a silent loss, which is why every path below asserts BOTH halves:
# no header, and the exact `sudo -- ...` line still on the page.
#
# The gate's own newline is the user's Enter echo, which a file-backed stdin
# never produces -- so the separator blank the script prints after the read
# is what terminates the gate line here.
if [ "$GIT_OK" -eq 1 ]; then
  EV_STALE="$FIX/ev-stale"; EV_STALE2="$FIX/ev-stale2"; EV_PINNED="$FIX/ev-pinned"
  for ur in "$EV_STALE" "$EV_STALE2" "$EV_PINNED"; do
    mkdir -p "$ur"
    bgit "$ur" init -q
    printf 'e1\n' > "$ur/f"; bgit "$ur" add f; bgit "$ur" commit -q -m e1
  done
  # Pinned at the commit they are on; the two stale ones then move past it.
  seed_state "$EV_STALE"  rev.git "$(bgit "$EV_STALE"  rev-parse 'HEAD^{commit}')"
  seed_rev "$EV_STALE2" "$(bgit "$EV_STALE2" rev-parse 'HEAD^{commit}')"
  seed_rev "$EV_PINNED" "$(bgit "$EV_PINNED" rev-parse 'HEAD^{commit}')"
  printf 'e2\n' > "$EV_STALE/f";  bgit "$EV_STALE"  commit -q -am e2
  printf 'e2\n' > "$EV_STALE2/f"; bgit "$EV_STALE2" commit -q -am e2

  # --- review <repo> --------------------------------------------------------
  ANS='
'
  run_preview review "$EV_STALE"
  assert_exit "$RC" 97 "an answered review gate reaches the elevation"
  assert_missing "$OUT" "Will run:" "review prints no prose header"
  assert_shows_cmd "$OUT" "sudo -- $PREVIEW review $EV_STALE" \
    "the exact argv stays on screen -- it is the only pre-auth disclosure"
  assert_contains "$OUT" "review 1 repo as root; Enter run" \
    "the gate counts the repo in the singular"
  assert_contains "$OUT" "n stop" "and names the key that stops"
  assert_contains "$OUT" "The preview above was orientation only." \
    "the orientation disclaimer stays"
  assert_before "$OUT" "The preview above was orientation only." "sudo -- $PREVIEW" \
    "the contract sentence sits above the command it describes"
  assert_before "$OUT" "sudo -- $PREVIEW" "review 1 repo" \
    "and the gate comes last, after the command has been read"

  ANS='
'
  run_preview review "$EV_STALE" "$EV_STALE2"
  assert_exit "$RC" 97 "the two-repo review reaches the elevation"
  assert_contains "$OUT" "review 2 repos as root" "the gate counts both repos"

  # The gate counts the ROUND, not the argv: a repo already at its pin was
  # skipped by the preview and buys no ceremony, so promising it would be a
  # count the root side then contradicts.
  ANS='
'
  run_preview review "$EV_PINNED" "$EV_STALE"
  assert_exit "$RC" 97 "a mixed batch still elevates for the stale repo"
  assert_contains "$OUT" "already pinned:" "the preview skips the pinned one"
  assert_contains "$OUT" "review 1 repo as root" \
    "and the gate counts only what the root side will review"

  # `n` is an answer now, not only Enter. It stops before sudo, names what
  # the verb leaves alone, and exits 2 -- the quiet decline, in the same
  # state words the root side would have used for the same verb.
  ANS='n
'
  run_preview review "$EV_STALE"
  assert_exit "$RC" 2 "n at the elevation gate stops"
  assert_contains "$OUT" "stopped; pin unchanged" "and names what stays unchanged"
  assert_missing "$OUT" "not an answer" "a typed n is an answer, never a typo"

  # y continues, exactly as Enter does.
  ANS='y
'
  run_preview review "$EV_STALE"
  assert_exit "$RC" 97 "y at the elevation gate reaches the elevation"

  # Anything else is NOT ACTED ON. This is the case that used to elevate:
  # the old gate matched n and let every other byte fall through into sudo,
  # so a typo bought an authentication. Now the gate asks again without
  # echoing what was typed, and the answer AFTER it is the one that decides.
  ANS='zzz
n
'
  run_preview review "$EV_STALE"
  assert_exit "$RC" 2 "an unknown answer does not elevate"
  assert_contains "$OUT" 'not an answer' \
    "the re-ask says so without echoing what was typed"
  assert_eq "$(grep -o 'Enter run' "$OUT" | wc -l | tr -d ' ')" 2 \
    "the re-ask prints the gate line again, so the answer sits beside its keys"
  assert_missing "$OUT" 'zzz' "the unknown answer is not echoed back"
  assert_contains "$OUT" "stopped; pin unchanged" "the answer after the re-ask decides"

  # End of input stops too: a closed tty is not consent.
  ANS=""
  run_preview review "$EV_STALE"
  assert_exit "$RC" 2 "EOF at the elevation gate stops"
  assert_contains "$OUT" "stopped; pin unchanged" "and takes the same decline line"

  # review has no --yes: its root side asks its own y/N on the terminal, so
  # the flag could only skip the gate that announces the authentication. It
  # is refused before sudo, as a usage error.
  ANS=""
  run_preview review "$EV_STALE" --yes
  assert_exit "$RC" 1 "review refuses --yes before sudo"
  assert_contains "$OUT" "usage: pinned" "as a usage error"
  assert_missing "$OUT" "sudo --" "and shows no command to elevate"

  # Off-tty there is nobody to answer: refuse rather than elevate unasked,
  # and name the terminal, since there is no flag that proceeds.
  NOTTY=1
  ANS=""
  run_preview review "$EV_STALE"
  assert_exit "$RC" 2 "off-tty review refuses"
  assert_contains "$OUT" "no tty for confirmation -- run it in a terminal" \
    "the refusal names the terminal"
  NOTTY=""

  # --- review --file --------------------------------------------------------
  # No preview of its own, so no contract sentence either: the launcher that
  # measured the files owns that line.
  ANS='
'
  run_preview review --file "$SUB/real.txt"
  assert_exit "$RC" 97 "an answered --file gate reaches the elevation"
  assert_missing "$OUT" "Will run:" "review --file prints no prose header"
  assert_shows_cmd "$OUT" "sudo -- $PREVIEW review --file $SUB/real.txt" \
    "the file ceremony's argv stays on screen"
  assert_contains "$OUT" "review 1 file as root; Enter run" \
    "the gate counts the file in the singular"
  assert_missing "$OUT" "The preview above was orientation only." \
    "and claims no preview it did not print"

  ANS='
'
  run_preview review --file "$SUB/real.txt" --file "$SUB/link.txt"
  assert_exit "$RC" 97 "two files reach the elevation too"
  assert_contains "$OUT" "review 2 files as root" "the gate counts both files"

  # A --file path heads the ceremony's diff as its label, so a line feed in
  # one is refused as the diff verb refuses it: pre-sudo, so it costs no
  # authentication, and root-side, before anything is read. The path is a
  # real file, so only the line feed can be what refuses.
  printf 'lf\n' > "$SUB/lf"$'\n'"name.txt"
  ANS='
'
  run_preview review --file "$SUB/real.txt" --file "$SUB/lf"$'\n'"name.txt"
  assert_exit "$RC" 1 "a --file path holding a line feed refuses before the elevation"
  assert_contains "$OUT" "✗ refused: a path holding a line feed cannot head a diff: $SUB/lf" \
    "in the diff verb's words, the path last"
  assert_missing "$OUT" "sudo -- " "and no sudo line is shown"
  assert_missing "$OUT" "Enter run" "nor a gate"
  ANS='y
'
  run_pinned review --file "$SUB/lf"$'\n'"name.txt"
  assert_exit "$RC" 1 "the root side refuses it too"
  assert_contains "$OUT" "✗ refused: a path holding a line feed cannot head a diff: $SUB/lf" \
    "in the same words"
  assert_missing "$OUT" "=== pinned: review" "before the ceremony begins"
  assert_absent "$(slot_of "$SUB/lf"$'\n'"name.txt")" "and nothing is recorded"

  # Every argv element is escaped on the sudo line: a tab in a path (an
  # argument, a single-line field) shows as its escape, never raw.
  printf 'tab\n' > "$SUB/tab"$'\t'"name.txt"
  ANS='
'
  run_preview review --file "$SUB/tab"$'\t'"name.txt"
  assert_exit "$RC" 97 "a path holding a tab reaches the elevation"
  assert_contains "$OUT" "'$SUB/tab${BS}u{9}name.txt'" "the sudo line shows the tab as its escape"
  if grep -q "$(printf '\t')" "$OUT"; then
    fail "no raw tab reaches the sudo line"
  else
    ok "no raw tab reaches the sudo line"
  fi

  # --- the display GROUPS each --file with the flags scoped to it -----------
  # --ignore-json-key binds POSITIONALLY to the --file it follows (arg parsing
  # refuses one that precedes any --file). A flat column of continuation lines
  # renders that scope invisible, so "which file do these ignores apply to" is
  # unanswerable from the very command the human is about to authenticate --
  # the whole point of disclosing the argv. assert_shows_cmd strips indentation
  # to keep the argv checks layout-free, so the grouping needs its own,
  # layout-pinning assertion here.
  ANS='
'
  run_preview review --file "$SUB/real.txt" --ignore-json-key model \
                     --file "$SUB/link.txt"
  assert_exit "$RC" 97 "a grouped --file/--ignore-json-key gate reaches the elevation"
  # Both --file rows at 4; the subordinate --ignore-json-key one step in at 6.
  if grep -qE '^    --file .*real\.txt' "$OUT" \
     && grep -qE '^      --ignore-json-key +model' "$OUT" \
     && grep -qE '^    --file .*link\.txt' "$OUT"; then
    ok "the ignore indents under its own --file (scope is visible)"
  else
    fail "the display does not group --ignore-json-key under its --file"
  fi
  # And the values still share ONE column across the two indent levels: the
  # group opener pads its flag 2 wider to absorb its subordinates' step.
  if awk '
      /^ *--(file|ignore-json-key|baseline) / {
        # column of the value = length of everything before it
        match($0, /^ *--[a-z-]+ +/); c = RLENGTH
        if (seen && c != col) { bad = 1 }
        seen = 1; col = c
      }
      END { exit bad }' "$OUT"; then
    ok "values share one column across both indent levels"
  else
    fail "the two indent levels split the value column"
  fi
  # A verb with no group-opening flag keeps a single, flat level.
  ANS='
'
  run_preview review "$EV_STALE"
  assert_exit "$RC" 97 "a repo review reaches the elevation"
  if grep -qE '^      --' "$OUT"; then
    fail "a verb with no --file groups must not indent a second level"
  else
    ok "no --file groups -> one flat flag level"
  fi

  # --- signer / ignorable ---------------------------------------------------
  ANS='
'
  run_preview signer add alice --file "$SUB/alice.pub"
  assert_exit "$RC" 97 "an answered signer gate reaches the elevation"
  assert_missing "$OUT" "Will run:" "signer prints no prose header"
  assert_shows_cmd "$OUT" "sudo -- $PREVIEW signer add alice --file $SUB/alice.pub" \
    "signer's argv stays on screen"
  assert_contains "$OUT" "record the key as root; Enter run" \
    "the gate names what root does with the key"
  assert_contains "$OUT" "As root, the ceremony shows the key and confirms" "the site's contract line survives"
  assert_missing "$OUT" "authenticate" "and it never names sudo's authentication as the consent"
  assert_before "$OUT" "As root, the ceremony shows the key" "sudo -- $PREVIEW signer" \
    "the contract sentence sits above the command"
  assert_before "$OUT" "sudo -- $PREVIEW signer" "record the key" \
    "and the gate comes last here too"

  ANS='
'
  run_preview signer remove alice --file "$SUB/alice.pub"
  assert_exit "$RC" 97 "signer remove reaches the elevation"
  assert_contains "$OUT" "remove the key as root" "its gate names the withdrawal"

  ANS='
'
  run_preview ignorable add model
  assert_exit "$RC" 97 "an answered ignorable gate reaches the elevation"
  assert_missing "$OUT" "Will run:" "ignorable prints no prose header"
  assert_shows_cmd "$OUT" "sudo -- $PREVIEW ignorable add model" "ignorable's argv stays on screen"
  assert_contains "$OUT" "record the grant as root; Enter run" \
    "the gate names what root does with the grant"

  ANS='
'
  run_preview ignorable remove model
  assert_exit "$RC" 97 "ignorable remove reaches the elevation"
  assert_contains "$OUT" "withdraw the grant as root" \
    "its gate names the withdrawal in the grant's own words"

  NOTTY=1
  ANS=""
  run_preview signer add alice --file "$SUB/alice.pub"
  assert_exit "$RC" 2 "off-tty signer refuses"
  assert_contains "$OUT" "no tty for confirmation -- run it in a terminal" \
    "with the same refusal every gate uses"
  ANS=""
  run_preview ignorable add model --yes
  assert_exit "$RC" 97 "ignorable --yes elevates with no terminal and no gate"
  assert_missing "$OUT" "Enter run" "no gate is printed under --yes"
  assert_contains "$OUT" "--yes answered its" "the contract line says the y/N is answered"
  assert_missing "$OUT" "until you answer y" "and promises no y/N"
  ANS=""
  run_preview signer add alice --file "$SUB/alice.pub" --yes
  assert_exit "$RC" 1 "signer --yes with --file refuses before sudo"
  assert_contains "$OUT" "--yes takes the key on the command line" "and names --key"
  ANS=""
  run_preview signer add --key "ssh-ed25519 AAAAexample" --principal a@b --yes
  assert_exit "$RC" 97 "signer --yes with --key elevates with no gate"
  assert_missing "$OUT" "Enter run" "no gate under --yes"
  NOTTY=""

  # --- tombstone / rekey ------------------------------------------------------
  # The record verbs share signer/ignorable's handoff shape: contract line,
  # command, gate. A record mutation is a trust mutation, so its argv is the
  # same pre-auth disclosure as everyone else's.
  ANS='
'
  run_preview tombstone "$FIX/ts-gone"
  assert_exit "$RC" 97 "an answered tombstone gate reaches the elevation"
  assert_missing "$OUT" "Will run:" "tombstone prints no prose header"
  assert_shows_cmd "$OUT" "sudo -- $PREVIEW tombstone $FIX/ts-gone" \
    "tombstone's argv stays on screen"
  assert_contains "$OUT" "tombstone the record as root; Enter run" \
    "the gate names the retirement in the verb's own word"
  assert_before "$OUT" "As root, the ceremony shows the record" "sudo -- $PREVIEW tombstone" \
    "the contract sentence sits above the command"
  assert_before "$OUT" "sudo -- $PREVIEW tombstone" "tombstone the record" \
    "and the gate comes last"

  ANS='
'
  run_preview rekey "$FIX/mv-old-gone" "$FIX/mv-new"
  assert_exit "$RC" 97 "an answered rekey gate reaches the elevation"
  assert_shows_cmd "$OUT" "sudo -- $PREVIEW rekey $FIX/mv-old-gone $FIX/mv-new" \
    "rekey's argv stays on screen"
  assert_contains "$OUT" "re-key the record as root; Enter run" \
    "the gate names the re-key"
  assert_before "$OUT" "old:" "As root, the ceremony shows the record" \
    "rekey's own preview stays above the handoff"

  ANS=""
  run_preview tombstone "$FIX/ts-gone" --yes
  assert_exit "$RC" 97 "--yes elevates tombstone without a gate"
  assert_missing "$OUT" "Enter run" "no gate is printed under --yes"
  assert_shows_cmd "$OUT" "sudo -- $PREVIEW tombstone $FIX/ts-gone --yes" \
    "the flag is shown where it will really be passed"
  assert_contains "$OUT" "--yes answered its" \
    "the contract line says --yes answered the confirmation"
  assert_missing "$OUT" "dialog" "and never names a sudo dialog as the consent"
  assert_missing "$OUT" "until you answer y" "and promises no y/N the root side will not ask"

  # --yes answers the gate; it is not the path and not a second path.
  ANS=""
  run_preview tombstone --yes
  assert_exit "$RC" 1 "tombstone with only --yes is still missing its path"
  assert_contains "$OUT" "usage: pinned" "and says so as a usage error"
  ANS=""
  run_preview rekey "$FIX/mv-old-gone" "$FIX/mv-new" --yes
  assert_exit "$RC" 97 "--yes elevates rekey without a gate"
  assert_missing "$OUT" "Enter run" "no gate under --yes"
  assert_shows_cmd "$OUT" "sudo -- $PREVIEW rekey $FIX/mv-old-gone $FIX/mv-new --yes" \
    "--yes is not taken for a third path"

  NOTTY=1
  ANS=""
  run_preview rekey "$FIX/mv-old-gone" "$FIX/mv-new"
  assert_exit "$RC" 2 "off-tty rekey refuses"
  assert_contains "$OUT" "no tty for confirmation -- pass --yes to answer it in advance" \
    "and names the flag that answers it"
  ANS=""
  run_preview tombstone "$FIX/ts-gone"
  assert_exit "$RC" 2 "off-tty tombstone without --yes refuses"
  assert_contains "$OUT" "pass --yes to answer it in advance" \
    "and names the flag that answers it"
  NOTTY=""

  # --- the root side, reached directly ------------------------------------
  # A direct `sudo pinned <verb> --yes` reaches the root parsers without the
  # pre-sudo check. review and signer --file refuse it before any ceremony;
  # the record verbs take it.
  ANS=""
  run_pinned review "$EV_STALE2" --yes
  assert_exit "$RC" 1 "the root side refuses review --yes"
  assert_contains "$OUT" "usage: pinned" "as a usage error"
  if command -v ssh-keygen >/dev/null 2>&1; then
    run_pinned signer add --file "$FIX/no-such-key.pub" --yes
    assert_exit "$RC" 1 "the root side refuses signer --file --yes"
    assert_contains "$OUT" "--yes takes the key on the command line" "and names --key"
  else
    skip "S8i signer --yes" "no ssh-keygen"
  fi
  if command -v jq >/dev/null 2>&1; then
    run_pinned ignorable list --yes
    assert_exit "$RC" 1 "ignorable list takes no --yes"
  else
    skip "S8i ignorable --yes" "no jq"
  fi

  # Far enough into do_tombstone to prove its parser took --yes (the refusal
  # comes from the slot, not from the grammar); rekey likewise.
  ANS=""
  run_pinned tombstone "$FIX/ts-gone" --yes
  assert_exit "$RC" 1 "tombstone with --yes reaches its own checks"
  assert_contains "$OUT" "nothing to tombstone" "and fails on the slot, not on the flag"
  assert_missing "$OUT" "usage: pinned" "--yes is not a usage error there"
  ANS=""
  run_pinned rekey "$FIX/mv-old-gone" "$FIX/mv-new" --yes
  assert_exit "$RC" 1 "rekey with --yes reaches its own checks"
  assert_missing "$OUT" "usage: pinned" "--yes is not a usage error there"

  # Every question names its object: setup's plan asks about the setup, and
  # running the uninstalled checkout copy asks about the copy, on its row.
  ANS='n
'
  run_preview setup
  assert_exit "$RC" 2 "declining setup's plan exits 2"
  assert_contains "$OUT" "run this setup? [y/N]" "setup's question names its object"
  printf 'n\n' > "$FIX/stdin"
  RC=0
  PINNED_TEST_NOTTY="" \
    "$PREVIEW_UNINST" tombstone "$FIX/ts-gone" <"$FIX/stdin" >"$OUT" 2>&1 || RC=$?
  assert_exit "$RC" 2 "declining the uninstalled copy exits 2"
  assert_eq "$(lines_before "$OUT" "run this copy?" 3 | cut -d'|' -f1)" "copy:       $PREVIEW_UNINST" \
    "the question about the uninstalled copy stands under its copy: row and the consequence"
  assert_contains "$OUT" "aborted; nothing ran" "and its decline says nothing ran"
  printf 'n\n' > "$FIX/stdin"
  RC=0
  PINNED_TEST_NOTTY="" \
    "$PREVIEW_UNINST" ignorable add model <"$FIX/stdin" >"$OUT" 2>&1 || RC=$?
  assert_exit "$RC" 2 "declining the uninstalled copy for a policy verb exits 2"
  assert_eq "$(lines_before "$OUT" "run this copy?" 2 | cut -d'|' -f1)" "copy:       $PREVIEW_UNINST" \
    "and asks about the copy on its row there too"

  # The elevation target is baked, never read from the environment: any
  # process running as the user can pre-set what a terminal inherits, and a
  # target taken from there would choose which root-owned program sudo runs
  # with pinned's arguments. An exported INSTALL_TARGET changes nothing,
  # whether it names another root-owned program or the very copy running.
  ANS=""
  RC=0
  printf '' > "$FIX/stdin"
  INSTALL_TARGET=/bin/sh PINNED_TEST_NOTTY="" \
    "$PREVIEW" tombstone "$FIX/ts-gone" --yes <"$FIX/stdin" >"$OUT" 2>&1 || RC=$?
  assert_exit "$RC" 97 "an INSTALL_TARGET in the environment still reaches the baked elevation"
  assert_shows_cmd "$OUT" "sudo -- $PREVIEW tombstone $FIX/ts-gone --yes" \
    "the command names the baked target"
  assert_missing "$OUT" "/bin/sh" "and never the program the environment named"
  printf 'n\n' > "$FIX/stdin"
  RC=0
  INSTALL_TARGET="$PREVIEW_UNINST" PINNED_TEST_NOTTY="" \
    "$PREVIEW_UNINST" tombstone "$FIX/ts-gone" <"$FIX/stdin" >"$OUT" 2>&1 || RC=$?
  assert_exit "$RC" 2 "an environment naming the running copy does not pass it off as installed"
  assert_contains "$OUT" "warning: pinned is not installed at $FIX/not-installed" \
    "the warning names the baked target"
else
  skip "S8i" "no git fixture"
fi

# ---------------------------------------------------------------------------
say "S8j: declare (name the release a pinned rev already is)"
# ---------------------------------------------------------------------------
# The record-mutation verb for the slot's `release` record. The invariant:
# a declaration may only name a tag that ALREADY resolves to the pinned rev
# -- deploy's own cross-check, run at declaration time -- so declare can
# never write a record deploy would refuse, and it never touches the rev,
# so nothing about what is BUILT can change here. --no-release clears the
# declaration and the slot goes rev-only. Both flags state a desired end
# state: a slot already there is a success, exit 0, with a no-change line.
if [ "$GIT_OK" -eq 1 ]; then
  REPO_DC="$FIX/decl-repo"
  mkdir -p "$REPO_DC"
  bgit "$REPO_DC" init -q
  printf 'd1\n' > "$REPO_DC/f"; bgit "$REPO_DC" add f; bgit "$REPO_DC" commit -q -m d1
  DC_C1="$(bgit "$REPO_DC" rev-parse 'HEAD^{commit}')"
  printf 'd2\n' > "$REPO_DC/f"; bgit "$REPO_DC" commit -q -am d2
  DC_C2="$(bgit "$REPO_DC" rev-parse 'HEAD^{commit}')"
  DC_SLOT="$(slot_of "$REPO_DC")"
  bgit "$REPO_DC" tag v1 "$DC_C2"

  # Unpinned: nothing for a name to be about.
  ANS=""
  run_pinned declare "$REPO_DC" --release v1
  assert_exit "$RC" 1 "an unpinned repo refuses"
  assert_contains "$OUT" "nothing is pinned here" "the refusal points at review"
  assert_absent "$DC_SLOT/release" "and no declaration was written"

  seed_rev "$REPO_DC" "$DC_C2"

  # A tag naming another commit: the invariant refuses, naming the commit
  # the tag actually points at.
  bgit "$REPO_DC" tag v0 "$DC_C1"
  ANS=""
  run_pinned declare "$REPO_DC" --release v0
  assert_exit "$RC" 1 "a tag naming another commit refuses"
  assert_contains "$OUT" "names ${DC_C1:0:10}, not the pinned ${DC_C2:0:10}" \
    "the refusal names the commit the tag actually points at"
  assert_absent "$DC_SLOT/release" "the slot stays rev-only"

  ANS=""
  run_pinned declare "$REPO_DC" --release v99
  assert_exit "$RC" 1 "a tag missing from the checkout refuses"
  assert_contains "$OUT" "this checkout has no such tag: v99" "and says so, the name last"
  assert_absent "$DC_SLOT/release" "without writing anything"

  # Out-of-grammar names refuse root-side, slot untouched...
  for badname in 'v1;rm -rf /' 'a..b' 'x.lock' -x; do
    ANS=""
    run_pinned declare "$REPO_DC" --release "$badname"
    assert_exit "$RC" 1 "out-of-grammar name '$badname' refuses"
    assert_absent "$DC_SLOT/release" "and leaves the slot untouched"
  done
  # ...and pre-sudo, before authentication costs a prompt: the preview stub
  # keeps the elevation live, so a bad argv must die at 1 and never reach
  # the sudo marker (97).
  ANS=""
  run_preview declare "$REPO_DC" --release 'a..b'
  assert_exit "$RC" 1 "an out-of-grammar name dies pre-sudo"
  ANS=""
  run_preview declare "$FIX/no-such-dir" --release v1
  assert_exit "$RC" 1 "a repo that is not a directory dies pre-sudo"

  # Both flags, and neither: usage.
  ANS=""
  run_pinned declare "$REPO_DC" --release v1 --no-release
  assert_exit "$RC" 1 "--release with --no-release is usage"
  assert_contains "$OUT" "usage: pinned" "and says so"
  ANS=""
  run_pinned declare "$REPO_DC"
  assert_exit "$RC" 1 "neither --release nor --no-release is usage"

  # A decline leaves the record unchanged.
  ANS='n
'
  run_pinned declare "$REPO_DC" --release v1
  assert_exit "$RC" 2 "declining exits 2"
  assert_contains "$OUT" "aborted; record unchanged" "the decline says so"
  assert_absent "$DC_SLOT/release" "and no declaration was written"

  # The verb's whole point: a rev-only slot gains its declaration.
  ANS='y
'
  run_pinned declare "$REPO_DC" --release v1
  assert_exit "$RC" 0 "declaring a valid name on a rev-only slot succeeds"
  assert_contains "$OUT" "names the pinned rev" "the display shows the invariant holding"
  assert_eq "$(lines_before "$OUT" "declare this release?" 6)" \
    "release:    (none)|          → v1|deploy:     ref=refs/tags/v1|✓ the tag names the pinned rev|Deploy then syncs this input's ref= to that name, and refuses if the live|tag ever stops naming the pinned rev.|" \
    "the rows show the transition and the effect, then the verdict, then the consequence, then the question"
  assert_contains "$OUT" "ref=refs/tags/v1" "the deploy row states the effect on the anchor"
  assert_file "$DC_SLOT/release" "the declaration was written"
  # (The verdict follows the unechoed answer on the question's line.)
  assert_contains "$OUT" "✓ declared: v1" "the verdict ends on the declared name"
  assert_missing "$OUT" "→ $DC_SLOT/release" "and does not name the record's storage path"
  assert_eq "$(cat "$DC_SLOT/release")" "v1" "and holds exactly the name"
  assert_eq "$(rev_in "$DC_SLOT/rev.git")" "$DC_C2" "the pin itself is untouched"

  # Re-declaring the same name is a no-op; no answer is consumed.
  ANS=""
  run_pinned declare "$REPO_DC" --release v1
  assert_exit "$RC" 0 "re-declaring the same name needs no answer"
  assert_contains "$OUT" "already declared" "and short-circuits"

  # status renders the declared state, and json carries the name.
  ANS=""
  run_pinned status "$REPO_DC"
  assert_exit "$RC" 0 "status exits 0 on a declared slot"
  assert_contains "$OUT" "release:    v1" "status shows the declared name"
  assert_missing "$OUT" "deploy syncs ref=" \
    "a live declaration is the normal state: its row alone, no detail line"
  ANS=""
  run_pinned list --under "$REPO_DC"
  assert_exit "$RC" 0 "list exits 0 over the declared slot"
  assert_missing "$OUT" "v1" "the default view leaves the release to status and json"
  ANS=""
  run_pinned_split list --format json --under "$REPO_DC"
  assert_eq "$(jq -r '.pins[0] | [.type, .kind, .release, .custody] | map(tostring) | join(" ")' "$OUT")" \
            "repo git v1 null" "the json form names a repo's kind and release, and no custody"

  # The stale state: the live tag stops naming the pin -- the early warning
  # for a deploy that would refuse.
  bgit "$REPO_DC" tag -f v1 "$DC_C1" >/dev/null
  ANS=""
  run_pinned status "$REPO_DC"
  assert_exit "$RC" 0 "status still answers on a stale declaration"
  assert_contains "$OUT" "the live tag names ${DC_C1:0:10}, not the pin -- deploy will refuse" \
    "the stale declaration is the loud third state"
  bgit "$REPO_DC" tag -f v1 "$DC_C2" >/dev/null

  # Clearing, and the rev-only state it leaves.
  ANS='y
'
  run_pinned declare "$REPO_DC" --no-release
  assert_exit "$RC" 0 "--no-release clears the declaration"
  assert_eq "$(lines_before "$OUT" "clear this release?" 3)" \
    "release:    v1|          → (none)|deploy:     the input's ref= stops being managed; it keeps whatever it says now|" \
    "the display shows the transition and its effect directly above the question"
  assert_contains "$OUT" "stops being managed" "and says what deploy stops doing"
  assert_contains "$OUT" "✓ cleared: v1" "the result line names the declaration it cleared"
  assert_eq "$(grep -A1 -e '✓ cleared: v1$' "$OUT" | sed -n 2p)" "           the slot is rev-only" \
    "and says what the slot is now on the line under it, in the value column"
  assert_absent "$DC_SLOT/release" "the slot is rev-only again"
  ANS=""
  run_pinned status "$REPO_DC"
  assert_contains "$OUT" "(rev-only; deploy leaves ref= alone)" \
    "status names the rev-only state instead of omitting the row"

  # The requested state already holds: a success with a no-change line,
  # symmetric with `already declared`; no answer is consumed.
  ANS=""
  run_pinned declare "$REPO_DC" --no-release
  assert_exit "$RC" 0 "--no-release on a rev-only slot is a success"
  assert_contains "$OUT" "already rev-only" "and says nothing changed"
  assert_absent "$DC_SLOT/release" "the slot is still rev-only"

  # A tombstoned slot is read_rev's own refusal.
  REPO_TS="$FIX/decl-tomb"
  seed_tombstone "$REPO_TS"
  mkdir -p "$REPO_TS"
  bgit "$REPO_TS" init -q
  printf 't1\n' > "$REPO_TS/f"; bgit "$REPO_TS" add f; bgit "$REPO_TS" commit -q -m t1
  ANS=""
  run_pinned declare "$REPO_TS" --release v1
  assert_exit "$RC" 1 "a tombstoned slot refuses"
  assert_contains "$OUT" "a tombstoned slot" "with read_rev's own refusal"

  # The elevation gates, in the verb's own words.
  ANS='
'
  run_preview declare "$REPO_DC" --release v1
  assert_exit "$RC" 97 "an answered declare gate reaches the elevation"
  assert_shows_cmd "$OUT" "sudo -- $PREVIEW declare $REPO_DC --release v1" \
    "the exact argv stays on screen"
  assert_contains "$OUT" "declare the release name as root; Enter run" \
    "the gate names the declaration"
  assert_contains "$OUT" "As root, the ceremony shows the record and confirms" "the record-verb contract line survives"
  ANS='
'
  run_preview declare "$REPO_DC" --no-release
  assert_exit "$RC" 97 "an answered clearing gate reaches the elevation"
  assert_contains "$OUT" "clear the declaration as root" \
    "its gate names the clearing"

  # --yes answers the y/N: no answer is read, and the record lands. The
  # plain form then lands the same way through its y/N.
  ANS=""
  run_pinned declare "$REPO_DC" --release v1 --yes
  assert_exit "$RC" 0 "declare --yes records with no answer on the terminal"
  assert_missing "$OUT" "[y/N]" "and asks nothing"
  assert_contains "$OUT" "✓ declared:" "the result is confirmed as always"
  assert_eq "$(cat "$DC_SLOT/release")" "v1" "the --yes declaration landed"
  ANS=""
  run_pinned declare "$REPO_DC" --no-release --yes
  assert_exit "$RC" 0 "declare --no-release --yes clears with no answer"
  assert_absent "$DC_SLOT/release" "and the declaration is gone"
  ANS='y
'
  run_pinned declare "$REPO_DC" --release v1
  assert_exit "$RC" 0 "the root side declares"
  assert_eq "$(cat "$DC_SLOT/release")" "v1" "and the declaration landed"

  # --- the legacy `tag` record heals at the first root ceremony ------------
  # One-shot rename inside ensure_tree, so no reader ever consults the old
  # name. The bytes travel verbatim, and the ceremony answers from the
  # renamed record: `already declared` proves the read came AFTER the heal.
  mv "$DC_SLOT/release" "$DC_SLOT/tag"
  ANS=""
  run_pinned declare "$REPO_DC" --release v1
  assert_exit "$RC" 0 "a ceremony over a legacy tag record succeeds"
  assert_contains "$OUT" "renamed the declared release name record" "and announces the heal"
  assert_contains "$OUT" "already declared" "answering from the renamed record"
  assert_absent "$DC_SLOT/tag" "the old record is gone"
  assert_eq "$(cat "$DC_SLOT/release")" "v1" "the new one holds the same bytes"

  # No reader consults `tag`: a slot holding BOTH, with differing contents,
  # reads exactly as one holding only `release` -- the assert that catches
  # a fallback reader sneaking back in.
  printf 'legacy-name\n' > "$DC_SLOT/tag"
  ANS=""
  run_pinned status "$REPO_DC"
  assert_exit "$RC" 0 "status answers over a slot holding both records"
  assert_contains "$OUT" "release:    v1" "status reads release"
  assert_missing "$OUT" "legacy-name" "and never the old record"
  ANS=""
  run_pinned_split list --format json --under "$REPO_DC"
  assert_eq "$(jq -r '.pins[0].release' "$OUT")" v1 "list reads release"
  assert_missing "$OUT" "legacy-name" "and never the old record"
  # A root ceremony refuses the ambiguity instead of picking a side: it
  # names the slot and the hand-fix, and touches neither file.
  ANS=""
  run_pinned declare "$REPO_DC" --release v1
  assert_exit "$RC" 1 "a slot holding both records refuses the ceremony"
  assert_contains "$OUT" "holds both a tag and a release record" "naming the survivor"
  assert_contains "$OUT" "rm '$DC_SLOT/tag'" "and the hand-fix, its path quoted (a slot name holds %)"
  assert_eq "$(cat "$DC_SLOT/tag")" "legacy-name" "the old file is untouched"
  assert_eq "$(cat "$DC_SLOT/release")" "v1" "and so is the record"
  rm -f "$DC_SLOT/tag"
  ANS=""
  run_pinned declare "$REPO_DC" --release v1
  assert_exit "$RC" 0 "the hand-fix restores the ceremony"
  assert_missing "$OUT" "renamed the declared" "with nothing left to heal"
else
  skip "S8j" "no git fixture"
fi

# ---------------------------------------------------------------------------
say "S9: ignored keys (ignored.json / approved / exit 5)"
# ---------------------------------------------------------------------------
# The tolerance path is jq-driven by construction (structural comparison of
# two JSON documents), so without jq there is nothing to exercise -- the
# no-jq behavior itself is the loud fallback tested at the end of S9.
if ! command -v jq >/dev/null 2>&1; then
  skip "S9" "no jq in the trusted PATH"
else
mkdir -p "$SUB/ig"

# A ceremony may only declare what the ignorable policy grants, so S9 opens
# by granting its keys everywhere; the SCOPING and the tiers are S10's
# subject. No machine tier here: absent means no machine constraint.
seed_policy_user '[{"path":["model"]},{"path":["effortLevel"]},{"path":["statusLine","command"]}]'

# The declaration is recorded ONLY by the ceremony, as the JSON array of key
# paths jq's delpaths wants. Custody is a SEPARATE decision: this slot
# declares ignored keys and keeps no witness of its own, so the comparison it
# enables needs one from the caller.
printf '{\n  "model": "opus",\n  "effortLevel": "high",\n  "permissions": {"deny": ["Bash"]}\n}\n' > "$SUB/ig/nocopy.json"
ANS='
y
'
run_pinned review --file "$SUB/ig/nocopy.json" --ignore-json-key model --ignore-json-key effortLevel
assert_exit "$RC" 0 "review with --ignore-json-key succeeds"
assert_contains "$OUT" "ignored:" "ceremony displays the proposed ignored keys"
assert_contains "$OUT" "model, effortLevel" "ceremony names them before the confirm"
assert_contains "$OUT" "may drift without re-approval" "ceremony states what ignoring means"
assert_contains "$OUT" "granted by user policy, everywhere" \
                "ceremony shows the keys' grant provenance on one line"
assert_contains "$OUT" "No copy is kept at rest" "ceremony states the custody consequence"
assert_file "$(slot_file_of "$SUB/ig/nocopy.json" ignored.json)" "ignored.json recorded"
assert_eq "$(cat "$(slot_file_of "$SUB/ig/nocopy.json" ignored.json)")" '[["model"],["effortLevel"]]' \
          "ignored.json holds the jq path array, in declaration order"
assert_absent "$(slot_file_of "$SUB/ig/nocopy.json" approved)" \
              "a declaration alone keeps no witness -- custody is opt-in"

# --store is what keeps the bytes, and it keeps exactly the approved ones.
printf '{\n  "model": "opus",\n  "effortLevel": "high",\n  "permissions": {"deny": ["Bash"]}\n}\n' > "$SUB/ig/copy.json"
COPY_SLOT="$(slot_of "$SUB/ig/copy.json")"
ANS='
y
'
run_pinned review --file "$SUB/ig/copy.json" --ignore-json-key model --store
assert_exit "$RC" 0 "review with a declaration AND --store succeeds"
assert_file "$COPY_SLOT/approved" "--store keeps the approved bytes"
assert_line "$OUT" "✓ approved copy kept" "the ceremony says the copy was written"
assert_contains "$OUT" "✓ ignoring: model" "the declared key is named, without a storage path"
assert_missing "$OUT" "/ignored.json" "and the declaration file is not"
assert_contains "$OUT" "kept in the slot" "the ceremony states the custody consequence"
assert_eq "$(digest_of "$COPY_SLOT/approved")" "$(awk '{print $1}' "$COPY_SLOT/pin.sha256")" \
          "the copy re-hashes to the pin beside it"
if cmp -s "$COPY_SLOT/approved" "$SUB/ig/copy.json"; then
  ok "the stored copy is byte-identical to what was approved"
else
  fail "the stored copy differs from the approved file"
fi
run_pinned verify "$SUB/ig/copy.json"
assert_exit "$RC" 0 "an unchanged file with a copy still verifies byte-exact"

# The pin stays byte-exact: `shasum -c` must keep working on a slot that
# declares ignored keys.
if (cd / && shasum -a 256 -c "$COPY_SLOT/pin.sha256" >/dev/null 2>&1); then
  ok "shasum -c still verifies the pin of an ignore-declaring slot"
else
  fail "shasum -c cross-check broke on an ignore-declaring slot"
fi

# REGRESSION: a slot that declares ignored keys AND holds a copy states both.
# Its copy-less sibling in the same directory takes the other branch, so one
# --under run covers both.
if command -v jq >/dev/null 2>&1; then
  run_pinned_split list --format json --under "$SUB/ig"
  assert_exit "$RC" 0 "list exits 0 over the ignore-declaring fixtures"
  assert_eq "$(jq -r '[.pins[] | select(.ignored != null) | .custody] | sort | join(" ")' "$OUT")" "kept none" \
            "a declaring slot states custody, with a copy or without"
  assert_contains "$OUT" '"model"' "the json form carries the declaration's key paths"
  assert_eq "$(jq -c '[.pins[] | select(.ignored != null) | .ignored[0]] | unique' "$OUT")" '[["model"]]' \
            "as stored: an array of key-path arrays"
fi

# Exit 5 via the slot's own copy, naming the key that actually moved.
printf '{\n  "model": "sonnet",\n  "effortLevel": "high",\n  "permissions": {"deny": ["Bash"]}\n}\n' > "$SUB/ig/copy.json"
run_pinned verify "$SUB/ig/copy.json"
assert_exit "$RC" 5 "drift confined to an ignored key -> 5"
assert_contains "$OUT" "ignored-drift: model" "5 names the drifted key on stdout"
assert_missing  "$OUT" "ignored-drift: effortLevel" "an unchanged declared key is not reported"

# --emit is byte-exact only: it must never hand a parser unapproved bytes.
run_pinned verify --emit "$SUB/ig/copy.json"
assert_exit "$RC" 11 "--emit never answers 5"
assert_missing "$OUT" "sonnet" "--emit prints nothing on a mismatch"

# A difference OUTSIDE the declared keys is a plain mismatch again.
printf '{\n  "model": "sonnet",\n  "effortLevel": "high",\n  "permissions": {"deny": []}\n}\n' > "$SUB/ig/copy.json"
run_pinned verify "$SUB/ig/copy.json"
assert_exit "$RC" 11 "drift outside the ignored keys -> 11"
assert_contains "$OUT" "differences remain outside" "the refusal says where the difference is"

# A slot that keeps no witness of its own needs a CALLER-BROUGHT one; without
# any witness it stays strict. --baseline is a permanent interface, not a
# transitional shim: custody is opt-in, so "the caller held the last approved
# bytes" is an ordinary, supported case.
printf '{\n  "model": "sonnet",\n  "effortLevel": "high",\n  "permissions": {"deny": ["Bash"]}\n}\n' > "$SUB/ig/nocopy.json"
run_pinned verify "$SUB/ig/nocopy.json"
assert_exit "$RC" 11 "no stored witness and no --baseline -> 11"
assert_contains "$OUT" "no --baseline" "the note says what is missing"
printf '{\n  "model": "opus",\n  "effortLevel": "high",\n  "permissions": {"deny": ["Bash"]}\n}\n' > "$FIX/baseline.json"
run_pinned verify --baseline "$FIX/baseline.json" "$SUB/ig/nocopy.json"
assert_exit "$RC" 5 "a caller baseline that re-hashes to the record enables 5"
assert_contains "$OUT" "ignored-drift: model" "the baseline path names the drifted key"
printf 'not the approved bytes\n' > "$FIX/forged.json"
run_pinned verify --baseline "$FIX/forged.json" "$SUB/ig/nocopy.json"
assert_exit "$RC" 11 "a baseline that does not re-hash to the record is refused"
assert_contains "$OUT" "does not re-hash" "the refusal names the failed self-check"

# Duplicate object keys anywhere on either side: abort, never guess which
# occurrence a consumer's parser keeps.
printf '{"model": "sonnet", "effortLevel": "high", "effortLevel": "low", "permissions": {"deny": ["Bash"]}}\n' \
  > "$SUB/ig/copy.json"
run_pinned verify "$SUB/ig/copy.json"
assert_exit "$RC" 11 "duplicate object keys refuse the tolerance path -> 11"
assert_contains "$OUT" "duplicate object keys" "the refusal names the duplication"

# A non-JSON file simply never parses, so it always falls back to strict.
printf 'container\n' > "$SUB/ig/lane"
ANS='
y
'
run_pinned review --file "$SUB/ig/lane" --ignore-json-key model --store
assert_exit "$RC" 0 "pinned does not restrict WHICH paths may declare ignored keys"
printf 'vm\n' > "$SUB/ig/lane"
run_pinned verify "$SUB/ig/lane"
assert_exit "$RC" 11 "a non-JSON file falls back to the byte-exact verdict"
assert_contains "$OUT" "not exactly one JSON document" "the note says why it could not be compared"

# A declaration outside the recorded SHAPE disables the feature loudly -- it
# never silently tolerates more than it says. (A leftover dotted-line file
# from before the JSON format lands right here: it is not JSON, so it is
# refused rather than guessed at.)
printf '{"model": "sonnet", "permissions": {"deny": ["Bash"]}}\n' > "$SUB/ig/bad.json"
ANS='
y
'
run_pinned review --file "$SUB/ig/bad.json" --ignore-json-key model
assert_exit "$RC" 0 "fixture: bad.json approved with a declaration"
seed_state "$SUB/ig/bad.json" ignored.json 'model'
printf '{"model": "opus", "permissions": {"deny": ["Bash"]}}\n' > "$SUB/ig/bad.json"
run_pinned verify "$SUB/ig/bad.json"
assert_exit "$RC" 11 "an old dotted-line declaration refuses the tolerance path"
assert_contains "$OUT" "outside the ignored-key shape" "the refusal names the shape"
seed_state "$SUB/ig/bad.json" ignored.json '["model"]'
run_pinned verify "$SUB/ig/bad.json"
assert_exit "$RC" 11 "an array of STRINGS (not of paths) refuses the tolerance path"
assert_contains "$OUT" "outside the ignored-key shape" "the shape refusal names arrays of strings"
seed_state "$SUB/ig/bad.json" ignored.json '[]'
run_pinned verify "$SUB/ig/bad.json"
assert_exit "$RC" 11 "an empty declaration refuses (it tolerates nothing)"
assert_contains "$OUT" "declares no keys" "the refusal names the empty declaration"

# An UNDECLARED format refuses exactly like an unknown rev.<vcs>.
rm -f "$(slot_file_of "$SUB/ig/bad.json" ignored.json)"
seed_state "$SUB/ig/bad.json" ignored.toml 'model = true'
run_pinned verify "$SUB/ig/bad.json"
assert_exit "$RC" 11 "an unrecognized ignored.<format> refuses the tolerance path"
assert_contains "$OUT" "unsupported ignored-key format" "the refusal names the undeclared format"
seed_state "$SUB/ig/bad.json" ignored.json '[["model"]]'
run_pinned verify "$SUB/ig/bad.json"
assert_exit "$RC" 11 "two ignored.<format> files at once refuse"
assert_contains "$OUT" "more than one ignored" "the refusal names the ambiguity"
rm -f "$(slot_file_of "$SUB/ig/bad.json" ignored.toml)"

# The approved copy is a slot INVARIANT: if it exists it must re-hash to the
# record beside it. A violation is malformed state, not a degraded compare.
BAD_SLOT="$(slot_of "$SUB/ig/bad.json")"
printf 'tampered copy\n' > "$BAD_SLOT/approved"
chmod 640 "$BAD_SLOT/approved"
run_pinned verify "$SUB/ig/bad.json"
assert_exit "$RC" 1 "an approved copy that does not re-hash is a malformed slot (exit 1)"
assert_contains "$OUT" "malformed slot" "the error names the malformation"
assert_contains "$OUT" "re-approve" "the error names the remediation"

# Re-approving the same bytes with a DIFFERENT declaration is not a no-op,
# and clearing is loud. EVERY extra is re-stated by every ceremony, so a
# plain review clears the declaration and drops the stored witness together.
printf '{"model": "opus", "keep": 1}\n' > "$SUB/ig/clear.json"
CLEAR_SLOT="$(slot_of "$SUB/ig/clear.json")"
ANS='
y
'
run_pinned review --file "$SUB/ig/clear.json" --ignore-json-key model --store
assert_exit "$RC" 0 "fixture: clear.json approved with a declaration + stored copy"
ANS='
y
'
ANS=""
run_pinned review --file "$SUB/ig/clear.json"
assert_exit "$RC" 1 "a plain review of a declaring slot is refused, not cleared"
assert_contains "$OUT" "ignored keys: model" "the refusal names the keys the slot keeps"
assert_contains "$OUT" "keep: --ignore-json-key model" "it spells the flags that keep them"
assert_contains "$OUT" "drop: --ignore-none" "and the flag that clears them on purpose"
assert_file "$CLEAR_SLOT/ignored.json" "the refused review leaves the declaration in place"
run_pinned review --file "$SUB/ig/clear.json" --ignore-none --ignore-json-key model
assert_exit "$RC" 1 "--ignore-none with --ignore-json-key on one --file is refused"
assert_contains "$OUT" "give one" "the refusal asks for one of them"
run_pinned review --ignore-none --file "$SUB/ig/clear.json"
assert_exit "$RC" 1 "--ignore-none before any --file is refused"
# The floor is mirrored pre-sudo: the same refusal before the authentication.
NOTTY="" run_preview review --file "$SUB/ig/clear.json"
assert_exit "$RC" 1 "the pre-sudo side refuses an unstated declaration too"
assert_contains "$OUT" "would drop what a slot keeps today" "with the same words"
assert_missing "$OUT" "review 1 file as root" "and before the elevation gate"
ANS='y
'
run_pinned review --file "$SUB/ig/clear.json" --ignore-none --no-store
assert_exit "$RC" 0 "re-approving identical bytes with --ignore-none --no-store runs"
assert_missing  "$OUT" "already approved" "a changed declaration defeats the no-op short-circuit"
assert_contains "$OUT" "ignored:  - model" "the ignored list marks the withdrawn key"
assert_contains "$OUT" "every key returns to byte-exact" "and what that means"
assert_contains "$OUT" "✓ unchanged" "identical bytes say so on the candidate row"
assert_missing "$OUT" "Enter open" "and open no gate over an empty diff"
assert_contains "$OUT" "kept in the slot → none" "and that custody is going with it"
assert_absent "$CLEAR_SLOT/ignored.json" "a plain review clears the declaration"
assert_absent "$CLEAR_SLOT/approved" "a plain review drops the stored copy"
printf '{"model": "sonnet", "keep": 1}\n' > "$SUB/ig/clear.json"
run_pinned verify "$SUB/ig/clear.json"
assert_exit "$RC" 11 "after clearing, the same drift is a plain mismatch again"

# --keep, per --file: keep what the slot holds (keys and copy), and typed keys
# ADD to the kept ones. The review screen lists the keys one per row and
# marks a change in the gutter like a diff.
printf '{"model": "opus", "effortLevel": "high", "keep": 1}\n' > "$SUB/ig/keep.json"
KEEP_SLOT="$(slot_of "$SUB/ig/keep.json")"
ANS='
y
'
run_pinned review --file "$SUB/ig/keep.json" --ignore-json-key model --store
assert_exit "$RC" 0 "fixture: keep.json approved with model and a stored copy"
ANS=""
run_pinned review --file "$SUB/ig/keep.json" --keep
assert_exit "$RC" 0 "--keep on unchanged bytes needs no answer"
assert_contains "$OUT" "already approved" "--keep restates exactly what the slot holds"
ANS='y
'
run_pinned review --file "$SUB/ig/keep.json" --keep --ignore-json-key effortLevel
assert_exit "$RC" 0 "--keep with a typed key runs"
assert_contains "$OUT" "ignored:    model" "the kept key is listed unmarked"
assert_contains "$OUT" "          + effortLevel" "the added key is marked +"
assert_contains "$OUT" "(--keep · these keys may drift without re-approval)" "the list names --keep as its source"
assert_contains "$OUT" "custody:    kept in the slot  (--keep ·" "custody names --keep as its source"
assert_eq "$(cat "$KEEP_SLOT/ignored.json")" '[["model"],["effortLevel"]]' "the kept and the added key are recorded"
assert_file "$KEEP_SLOT/approved" "--keep keeps the stored copy"
ANS='y
'
run_pinned review --file "$SUB/ig/keep.json" --ignore-json-key effortLevel --store
assert_exit "$RC" 0 "listing the keys without --keep removes the others"
assert_contains "$OUT" "ignored:  - model" "the removed key is marked -"
assert_contains "$OUT" "            effortLevel" "the remaining key is listed unmarked"
assert_eq "$(cat "$KEEP_SLOT/ignored.json")" '[["effortLevel"]]' "only the listed key is recorded"
ANS=""
run_pinned review --file "$SUB/ig/keep.json"
assert_exit "$RC" 1 "a bare review of a slot with extras refuses"
assert_contains "$OUT" "✗ refused: this review would drop what a slot keeps today" "with the verdict label"
assert_contains "$OUT" "to keep everything as it is:" "and offers the one-flag form"
assert_contains "$OUT" "pinned review --file $SUB/ig/keep.json --keep" "as a command to paste"
run_pinned review --file "$SUB/ig/keep.json" --ignore-json-key model --no-store
assert_exit "$RC" 1 "a review that typed some extras refuses on the rest"
assert_missing "$OUT" "to keep everything as it is:" "without the --keep line, which would add the kept keys to the typed ones"
run_pinned review --file "$SUB/ig/keep.json" --keep --ignore-none
assert_exit "$RC" 1 "--keep with --ignore-none is refused"
assert_contains "$OUT" "give one" "as a contradiction"
run_pinned review --keep --file "$SUB/ig/keep.json"
assert_exit "$RC" 1 "--keep before any --file is refused"
assert_contains "$OUT" "--keep must follow the --file" "the refusal names the rule"
run_pinned review --store --file "$SUB/ig/keep.json"
assert_exit "$RC" 1 "--store before any --file is refused"
assert_contains "$OUT" "--store must follow the --file" "custody belongs to a file now"
run_pinned review --file "$SUB/ig/keep.json" --store --no-store
assert_exit "$RC" 1 "--store with --no-store on one --file is refused"
# Custody per --file: one review can keep one copy and drop another.
printf '{"model": "opus"}\n' > "$SUB/ig/other.json"
OTHER_SLOT="$(slot_of "$SUB/ig/other.json")"
ANS='
y
'
run_pinned review --file "$SUB/ig/other.json" --ignore-json-key model --store
assert_exit "$RC" 0 "fixture: other.json approved with a copy"
ANS='y
y
'
run_pinned review --file "$SUB/ig/keep.json" --keep --file "$SUB/ig/other.json" --keep --no-store
assert_exit "$RC" 0 "one review keeps one copy and drops another"
assert_file "$KEEP_SLOT/approved" "the --keep file keeps its copy"
assert_absent "$OTHER_SLOT/approved" "the --no-store file drops its copy"
assert_eq "$(cat "$OTHER_SLOT/ignored.json")" '[["model"]]' "and --keep still kept its keys"

# Tombstoning retires the extras with the record.
printf '{"model": "opus"}\n' > "$SUB/ig/doomed.json"
DOOM_SLOT="$(slot_of "$SUB/ig/doomed.json")"
ANS='
y
'
run_pinned review --file "$SUB/ig/doomed.json" --ignore-json-key model --store
assert_exit "$RC" 0 "fixture: doomed.json approved with extras"
rm -f "$SUB/ig/doomed.json"
ANS='y
'
run_pinned tombstone "$SUB/ig/doomed.json"
assert_exit "$RC" 0 "tombstone succeeds"
assert_absent "$DOOM_SLOT/ignored.json" "tombstone drops the declaration"
assert_absent "$DOOM_SLOT/approved" "tombstone drops the approved copy"

# Surfaces: list lists, status reports the declaration and the ~ state.
run_pinned list --under "$SUB/ig"
assert_exit "$RC" 0 "list exits 0 with ignore-declaring slots present"
assert_contains "$OUT" "nocopy.json" "list still prints the entry"
ANS=""
run_pinned status "$SUB/ig/nocopy.json"
assert_exit "$RC" 0 "status exits 0"
assert_contains "$OUT" "model, effortLevel" "status reports the declared keys"
assert_contains "$OUT" "re-approve with --store" "status says how a copy-less slot gets custody"
run_pinned status "$SUB/ig/copy.json"
assert_contains "$OUT" "live file differs" "status agrees with verify on a real mismatch"

# Argument surface.
ANS=""
run_pinned review --file "$SUB/ig/nocopy.json" --ignore-json-key 'permissions.deny[0]'
assert_exit "$RC" 1 "an out-of-grammar --ignore-json-key is refused up front"
assert_contains "$OUT" "outside the key grammar" "the refusal names the grammar"
# --store COMBINES FREELY. Custody serves the tolerant comparison, but also
# archives what was approved and feeds pinned cat, so it means something on a
# ceremony that declares nothing -- the old "--store applies to a ceremony
# that declares --ignore-json-key" pairing refusal must stay gone.
ANS='
n
'
run_pinned review --file "$SUB/ig/nocopy.json" --ignore-none --store
assert_exit "$RC" 0 "--store on a ceremony that declares NO ignored keys is accepted"
assert_missing "$OUT" "--store applies to a ceremony" "the retired pairing refusal does not come back"
assert_contains "$OUT" "kept in the slot" "custody stands on its own in the display"
# It is still the FILE ceremony's flag: a repo review has no bytes to keep.
ANS=""
run_pinned review "$SUB" --store
assert_exit "$RC" 1 "--store outside the --file ceremony is refused"
assert_contains "$OUT" "--store must follow the --file it belongs to" "the refusal names the rule"
run_pinned review "$SUB" --no-store
assert_exit "$RC" 1 "--no-store outside the --file ceremony is refused"
run_pinned review --ignore-json-key model --file "$SUB/ig/nocopy.json"
assert_exit "$RC" 1 "--ignore-json-key before any --file is refused"
assert_contains "$OUT" "must follow the --file" "the refusal names the ordering rule"

# Unit-level: the projection guard and the path builder, through the probe.
run_probe ign_paths_json "model effortLevel statusLine.command"
assert_eq "$POUT" '[["model"],["effortLevel"],["statusLine","command"]]' \
          "ign_paths_json builds the jq path array"
printf '{"a":{"x":1},"a":{"y":2}}\n' > "$FIX/dup.json"
run_probe json_projectable "$FIX/dup.json" side
assert_exit "$RC" 1 "json_projectable refuses object-valued duplicate keys"
printf '{"a":{"x":1},"b":{"y":2}}\n' > "$FIX/clean.json"
run_probe json_projectable "$FIX/clean.json" side
assert_exit "$RC" 0 "json_projectable accepts a duplicate-free document"
printf '{"a":1}{"b":2}\n' > "$FIX/two.json"
run_probe json_projectable "$FIX/two.json" side
assert_exit "$RC" 1 "json_projectable refuses a concatenated document stream"
printf '{"a":1}\000' > "$FIX/nul.json"
run_probe json_projectable "$FIX/nul.json" side
assert_exit "$RC" 1 "json_projectable refuses NUL bytes jq would tolerate"
run_probe ign_key_path_json "statusLine.command"
assert_eq "$POUT" '["statusLine","command"]' "ign_key_path_json builds one jq path"
fi

# ---------------------------------------------------------------------------
say "S10: the ignorable policy (tiers, ceremony, enforcement)"
# ---------------------------------------------------------------------------
# The ladder: machine policy >= user policy >= slot declaration >= tolerated
# drift. Every rung is jq-shaped, so this section needs jq exactly like S9.
if ! command -v jq >/dev/null 2>&1; then
  skip "S10" "no jq in the trusted PATH"
else
mkdir -p "$SUB/pol/in" "$SUB/pol/inx"
JSON_IN='{"model": "opus", "keep": 1}'
printf '%s\n' "$JSON_IN" > "$SUB/pol/in/s.json"
printf '%s\n' "$JSON_IN" > "$SUB/pol/inx/s.json"

# An absent user tier grants nothing: the ceremony refuses, and says exactly
# which command grants it. This is also the first-deploy state, so a refusal
# here must never read as breakage.
rm -f "$POLICY_USER" "$PINNED_MACHINE_POLICY"
ANS='
y
'
run_pinned review --file "$SUB/pol/in/s.json" --ignore-json-key model
assert_exit "$RC" 1 "no policy at all -> the ceremony refuses the declaration"
assert_contains "$OUT" "does not grant these keys" "the refusal names the missing grant"
assert_contains "$OUT" "sudo pinned ignorable add model --under $SUB/pol/in" \
                "the refusal names the exact grant command"
assert_absent "$(slot_file_of "$SUB/pol/in/s.json" pin.sha256)" "nothing was recorded"

ANS=""
run_pinned ignorable list
assert_exit "$RC" 0 "ignorable list runs unprivileged with no policy at all"
assert_contains "$OUT" "no machine constraint" "list says the machine tier is absent"
assert_contains "$OUT" "nothing is ignorable" "list says an absent user tier grants nothing"

# The grant ceremony writes the user tier.
ANS='y
'
run_pinned ignorable add model --under "$SUB/pol/in"
assert_exit "$RC" 0 "ignorable add succeeds"
assert_contains "$OUT" "granted" "the ceremony confirms the grant"
assert_contains "$OUT" "under $SUB/pol/in" "the ceremony states the scope"
assert_file "$POLICY_USER" "the user tier is written"
assert_eq "$(jq -c . "$POLICY_USER")" "[{\"path\":[\"model\"],\"under\":\"$SUB/pol/in\"}]" \
          "the entry is {path, under}"

ANS='y
'
run_pinned ignorable add model --under "$SUB/pol/in"
assert_exit "$RC" 1 "a duplicate grant is refused"
assert_contains "$OUT" "already granted" "the duplicate refusal names the reason"
ANS='y
'
run_pinned ignorable add model --under "relative/dir"
assert_exit "$RC" 1 "a relative --under is refused"
assert_contains "$OUT" "absolute" "the refusal names the requirement"
ANS='y
'
run_pinned ignorable remove effortLevel --under "$SUB/pol/in"
assert_exit "$RC" 1 "removing an entry that does not exist is refused"
assert_contains "$OUT" "no such grant" "the refusal names the missing entry"
ANS='y
'
run_pinned ignorable remove model
assert_exit "$RC" 1 "removing the same key at a DIFFERENT scope is refused"
assert_contains "$OUT" "no such grant" "remove matches key AND scope"

ANS=""
run_pinned ignorable list
assert_exit "$RC" 0 "ignorable list exits 0 with a user tier"
assert_contains "$OUT" "effective" "list shows the effective intersection"
assert_contains "$OUT" "under $SUB/pol/in" "list shows each entry's scope"

# In scope the ceremony proceeds; one component further along it refuses --
# the same boundary rule list --under uses (/pol/in is not /pol/inx).
ANS='
y
'
run_pinned review --file "$SUB/pol/in/s.json" --ignore-json-key model --store
assert_exit "$RC" 0 "a granted key in scope approves"
assert_contains "$OUT" "granted by user policy, under $SUB/pol/in" "provenance names the scope"

# MIXED SCOPES: keys whose grants reach differently cannot share one clause,
# so the collapsed line names the reach per key instead.
seed_policy_user "[{\"path\":[\"model\"],\"under\":\"$SUB/pol/in\"},{\"path\":[\"effortLevel\"]}]"
printf '{"model": "opus", "effortLevel": "high", "keep": 1}\n' > "$SUB/pol/in/m.json"
ANS='
y
'
run_pinned review --file "$SUB/pol/in/m.json" --ignore-json-key model --ignore-json-key effortLevel
assert_exit "$RC" 0 "two granted keys at different scopes approve"
assert_eq "$(next_line "$OUT" "ignored:    model")" "            under $SUB/pol/in" \
  "a mixed set puts each key's scope on a dim line under its row"
assert_eq "$(next_line "$OUT" "            effortLevel")" "            everywhere" "for every key"
assert_contains "$OUT" "granted by user policy, scope per key" \
                "mixed scopes name each key's reach"
seed_policy_user "[{\"path\":[\"model\"],\"under\":\"$SUB/pol/in\"}]"

ANS='
y
'
run_pinned review --file "$SUB/pol/inx/s.json" --ignore-json-key model
assert_exit "$RC" 1 "the same key one component off the scope is refused"
assert_contains "$OUT" "does not grant these keys" "the near-miss refusal is the policy refusal"

# NARROWING BITES IMMEDIATELY: the grant is checked at USE time, so
# withdrawing it turns the tolerated drift back into a plain mismatch with
# no re-ceremony anywhere.
printf '{"model": "sonnet", "keep": 1}\n' > "$SUB/pol/in/s.json"
ANS=""
run_pinned verify "$SUB/pol/in/s.json"
assert_exit "$RC" 5 "drift in a granted, declared key -> 5"
ANS='y
'
run_pinned ignorable remove model --under "$SUB/pol/in"
assert_exit "$RC" 0 "the grant is withdrawn"
assert_contains "$OUT" "withdrawn" "the ceremony confirms the withdrawal"
ANS=""
run_pinned verify "$SUB/pol/in/s.json"
assert_exit "$RC" 11 "the recorded key loses its grant -> plain 11, no re-ceremony"
assert_contains "$OUT" "no longer grants" "the note says the grant is gone"
assert_contains "$OUT" "model" "the note names the key that lost it"

# MACHINE TIER: the effective policy is the intersection. A user entry the
# machine tier does not cover grants nothing, even though it is recorded.
seed_policy_user "[{\"path\":[\"model\"]}]"
seed_policy_machine "[{\"path\":[\"model\"],\"under\":\"$SUB/pol/in\"}]"
ANS=""
run_pinned ignorable list
assert_exit "$RC" 0 "list exits 0 with both tiers"
assert_contains "$OUT" "everywhere" "the user tier's unscoped entry is shown"

# --yes answers the grant's y/N, and refuses a grant the machine tier does
# not cover, since its note would then be read by nobody.
ANS=""
run_pinned ignorable add effortLevel --yes
assert_exit "$RC" 1 "an uncovered grant under --yes refuses"
assert_contains "$OUT" "does not cover this scope: $PINNED_MACHINE_POLICY" "naming the machine policy, last"
assert_missing "$OUT" "target:" "and printing no rows: a refusal is no record"
assert_eq "$(jq -c . "$POLICY_USER")" '[{"path":["model"]}]' "and the user tier is unchanged"
ANS=""
run_pinned ignorable add model --under "$SUB/pol/in" --yes
assert_exit "$RC" 0 "a covered grant under --yes is recorded with no answer"
assert_missing "$OUT" "[y/N]" "and asks nothing"
assert_contains "$OUT" "✓ granted:" "the result is confirmed as always"
ANS=""
run_pinned ignorable remove model --under "$SUB/pol/in" --yes
assert_exit "$RC" 0 "remove --yes withdraws with no answer"
assert_eq "$(jq -c . "$POLICY_USER")" '[{"path":["model"]}]' "the user tier is back as it was"
printf '%s\n' "$JSON_IN" > "$SUB/pol/in/s.json"
ANS='
y
'
run_pinned review --file "$SUB/pol/in/s.json" --ignore-json-key model --store
assert_exit "$RC" 1 "an unscoped user grant is NOT covered by a scoped machine entry"
assert_contains "$OUT" "does not grant these keys" "the intersection refuses it"

# Narrower than the machine scope is inside it; equal is inside it too.
seed_policy_user "[{\"path\":[\"model\"],\"under\":\"$SUB/pol/in/deeper\"}]"
mkdir -p "$SUB/pol/in/deeper"
printf '%s\n' "$JSON_IN" > "$SUB/pol/in/deeper/s.json"
ANS='
y
'
run_pinned review --file "$SUB/pol/in/deeper/s.json" --ignore-json-key model --store
assert_exit "$RC" 0 "a user scope BELOW the machine scope survives the intersection"
assert_contains "$OUT" "under $SUB/pol/in/deeper" "provenance names the narrower scope"
assert_eq "$(next_line "$OUT" "            granted by user policy, under $SUB/pol/in/deeper")" \
  "            within the machine policy at $PINNED_MACHINE_POLICY" \
  "the machine tier follows the provenance line, each ending on its own path"

# An unusable tier grants nothing -- on either rung, at both ends.
seed_policy_machine '{"path": ["model"]}'
ANS='
y
'
run_pinned review --file "$SUB/pol/in/deeper/s.json" --ignore-json-key model
assert_exit "$RC" 1 "an unusable machine tier stops the ceremony"
assert_contains "$OUT" "not a valid ignorable policy" "the refusal names the invalid tier"
printf '{"model": "sonnet", "keep": 1}\n' > "$SUB/pol/in/deeper/s.json"
ANS=""
run_pinned verify "$SUB/pol/in/deeper/s.json"
assert_exit "$RC" 11 "an unusable policy refuses the tolerance path at verify too"
assert_contains "$OUT" "cannot be read" "the note says the policy could not be read"

seed_policy_machine '[{"path": ["model"], "nope": 1}]'
ANS=""
run_pinned ignorable list
assert_exit "$RC" 1 "an entry with an unknown key is refused (it could be a constraint)"
seed_policy_machine "[{\"path\":[\"model\"],\"under\":\"relative\"}]"
ANS=""
run_pinned ignorable list
assert_exit "$RC" 1 "a non-absolute under is refused"
rm -f "$PINNED_MACHINE_POLICY"

# ensure_tree SELF-HEALS the allowed_signers move, loudly, at the next root
# ceremony -- and leaves the old directory behind only if something else is
# still in it.
mkdir -p "$PINNED_ROOT/$USERNAME/signers"
printf 'harness ssh-ed25519 AAAAfake\n' > "$PINNED_ROOT/$USERNAME/signers/allowed_signers"
chmod 640 "$PINNED_ROOT/$USERNAME/signers/allowed_signers"
printf '%s\n' "$JSON_IN" > "$SUB/pol/heal.json"
ANS='
y
'
run_pinned review --file "$SUB/pol/heal.json"
assert_exit "$RC" 0 "a root ceremony runs with a legacy signers/ dir present"
assert_contains "$OUT" "moved allowed_signers into the policy dir" "the move is announced"
assert_file "$PINNED_ROOT/$USERNAME/policy/allowed_signers" "allowed_signers now lives in policy/"
assert_eq "$(cat "$PINNED_ROOT/$USERNAME/policy/allowed_signers")" "harness ssh-ed25519 AAAAfake" \
          "the moved file keeps its content"
assert_absent "$PINNED_ROOT/$USERNAME/signers" "the emptied legacy dir is removed"
assert_missing "$OUT" "note: removed the now-empty legacy dir" \
               "the removal rides the move-note when one run does both"

# An EARLIER run did the move and left the empty dir behind: the removal is
# then a note of its own, never a continuation indented under nothing.
mkdir -p "$PINNED_ROOT/$USERNAME/signers"
printf '%s\n' "$JSON_IN" > "$SUB/pol/heal2.json"
ANS='
y
'
run_pinned review --file "$SUB/pol/heal2.json"
assert_exit "$RC" 0 "a root ceremony runs with an empty legacy signers/ dir"
assert_missing "$OUT" "moved allowed_signers" "there was nothing left to move"
assert_contains "$OUT" "note: removed the now-empty legacy dir" \
                "the orphaned removal stands on its own note"
assert_absent "$PINNED_ROOT/$USERNAME/signers" "the empty legacy dir is removed too"
fi

# ---------------------------------------------------------------------------
say "S11: slot (the name resolver)"
# ---------------------------------------------------------------------------
# `slot` prints ONE line -- the slot directory -- for any path, and never
# answers existence. Lane launchers select their launch payload with it, so
# the encoding must never be reimplemented outside pinned.
mkdir -p "$SUB/s"
printf '{"measured": true}\n' > "$SUB/s/measured.json"
ANS='
y
'
run_pinned review --file "$SUB/s/measured.json"
assert_exit "$RC" 0 "fixture: measured.json approved"
ANS=""
run_pinned slot "$SUB/s/measured.json"
assert_exit "$RC" 0 "slot on a measured FILE exits 0"
assert_eq "$(cat "$OUT")" "$(slot_of "$SUB/s/measured.json")" "slot prints one line: the slot dir"
assert_file "$(cat "$OUT")/pin.sha256" "the printed dir is the one the ceremony wrote"

run_pinned slot "$SUB/s/absent/never-written.json"
assert_exit "$RC" 0 "slot on an ABSENT path under an existing dir exits 0"
assert_eq "$(cat "$OUT")" "$(slot_of "$SUB/s/absent/never-written.json")" \
          "an absent path resolves to its slot dir (a name, not an oracle)"
assert_absent "$(cat "$OUT")" "and that dir does not exist -- consumers guard with -d"

run_pinned slot "$SUB/s/gone/../x"
assert_exit "$RC" 1 "a '..' tail below a missing directory refuses"
assert_contains "$OUT" ".. below a missing directory" "the refusal names the reason"

run_pinned slot "$SUB/l"
assert_exit "$RC" 0 "slot on a plain DIRECTORY exits 0 (no git work tree needed)"
assert_eq "$(cat "$OUT")" "$(slot_of "$SUB/l")" "a directory encodes exactly like a file"
DIR_SLOT="$(cat "$OUT")"
run_pinned slot "$SUB/l/"
assert_eq "$(cat "$OUT")" "$DIR_SLOT" "a trailing slash resolves to the same slot"

run_pinned slot "$SUB/s/measured.json" "$SUB/s/absent/never-written.json"
assert_exit "$RC" 1 "slot takes exactly one path"

# ---------------------------------------------------------------------------
say "S12: cat (custody's verified reader)"
# ---------------------------------------------------------------------------
# Custody without a verified reader would invite consumers to open slot files
# directly, which is the one thing nothing outside pinned may do. cat is that
# reader: it re-hashes the stored witness against the record and only then
# emits it, and it puts NOTHING on stdout in any failure case -- which is why
# these cases use the split-stream driver.
mkdir -p "$SUB/c"
printf '{"served": true}\n' > "$SUB/c/served.json"
CAT_SLOT="$(slot_of "$SUB/c/served.json")"
ANS='
y
'
run_pinned review --file "$SUB/c/served.json" --store
assert_exit "$RC" 0 "fixture: served.json approved with custody"
ANS=""
run_pinned_split cat "$SUB/c/served.json"
assert_exit "$RC" 0 "a witness that re-hashes to the record is served -> 0"
if cmp -s "$OUT" "$SUB/c/served.json"; then
  ok "cat emits the approved bytes, byte for byte and undecorated"
else
  fail "cat's output differs from the approved bytes"
fi

# DELIBERATE: cat serves even when the live file has DRIFTED. A consumer on
# this rung reads custody, not the live path -- the approved bytes are the
# content it is entitled to, and the live file is the editing surface waiting
# for its next ceremony. Whether the two agree is verify's question.
printf '{"served": false}\n' > "$SUB/c/served.json"
run_pinned verify "$SUB/c/served.json"
assert_exit "$RC" 11 "the drifted live file is a mismatch for verify"
run_pinned_split cat "$SUB/c/served.json"
assert_exit "$RC" 0 "cat serves DESPITE live drift -- one job per verb"
assert_eq "$(cat "$OUT")" '{"served": true}' "and serves the APPROVED bytes, not the live ones"
printf '{"served": true}\n' > "$SUB/c/served.json"

# 16: a valid record with no witness at all. New code, tens class, because
# the ceremony is what fixes it.
printf 'no custody here\n' > "$SUB/c/bare.txt"
ANS='
y
'
run_pinned review --file "$SUB/c/bare.txt"
assert_exit "$RC" 0 "fixture: bare.txt approved without --store"
ANS=""
run_pinned_split cat "$SUB/c/bare.txt"
assert_exit "$RC" 16 "a record with no stored witness -> 16"
assert_eq "$(cat "$OUT")" "" "nothing reaches stdout"
assert_contains "$ERRF" "keeps no approved copy" "16 names what is missing"
assert_contains "$ERRF" "--store" "16 names the remediation"

run_pinned_split cat "$SUB/c/never-pinned.txt"
assert_exit "$RC" 10 "no record for the path -> 10"
assert_eq "$(cat "$OUT")" "" "nothing reaches stdout"
assert_contains "$ERRF" "no slot" "10 names the state"

seed_tombstone "$SUB/c/retired.txt"
run_pinned_split cat "$SUB/c/retired.txt"
assert_exit "$RC" 13 "a tombstoned path -> 13"
assert_eq "$(cat "$OUT")" "" "nothing reaches stdout"
assert_contains "$ERRF" "no approved content to serve" "13 says why there is nothing"

# THE WITNESS INVARIANT: a witness can only ever NARROW a comparison, never
# stand in for the live file. A file that is GONE is 20 for both verbs --
# custody does not rescue it, and must not go on serving a removed file's
# content to consumers that never notice it went.
printf 'here for now\n' > "$SUB/c/vanish.txt"
VANISH_SLOT="$(slot_of "$SUB/c/vanish.txt")"
ANS='
y
'
run_pinned review --file "$SUB/c/vanish.txt" --store
assert_exit "$RC" 0 "fixture: vanish.txt approved with custody"
assert_file "$VANISH_SLOT/approved" "the witness is in the slot"
rm -f "$SUB/c/vanish.txt"
ANS=""
run_pinned verify "$SUB/c/vanish.txt"
assert_exit "$RC" 20 "a stored witness does not rescue a missing file: verify still 20"
run_pinned_split cat "$SUB/c/vanish.txt"
assert_exit "$RC" 20 "and cat refuses to serve a removed file -> 20"
assert_eq "$(cat "$OUT")" "" "nothing reaches stdout"
assert_contains "$ERRF" "custody does not serve a removed file" "20 names the rule"

# A witness that does not re-hash is a MALFORMED SLOT, the same class verify
# hard-errors on: root-owned bytes that are not the approved bytes are
# incoherent state, not weak evidence.
printf 'tampered witness\n' > "$CAT_SLOT/approved"
chmod 600 "$CAT_SLOT/approved"
run_pinned_split cat "$SUB/c/served.json"
assert_exit "$RC" 1 "a witness that does not re-hash -> 1"
assert_eq "$(cat "$OUT")" "" "nothing reaches stdout"
assert_contains "$ERRF" "malformed slot" "the error names the malformation"
assert_contains "$ERRF" "re-approve" "the error names the remediation"

# 30 is the slot's own ownership/mode invariant. verify answers 1 here (for a
# gate, a record it cannot trust is a structural failure of the tool); cat
# answers 30, because for a READER it is the same class as a wrong-mode live
# file -- something chmod fixes, not something to re-approve.
ANS='y
'
run_pinned review --file "$SUB/c/served.json" --store
assert_exit "$RC" 0 "fixture: served.json re-approved to reset the slot"
ANS=""
chmod 660 "$CAT_SLOT/approved"
run_pinned_split cat "$SUB/c/served.json"
assert_exit "$RC" 30 "a group-writable witness -> 30"
assert_eq "$(cat "$OUT")" "" "nothing reaches stdout"
assert_contains "$ERRF" "group/other-writable" "30 names the invariant"
chmod 600 "$CAT_SLOT/approved"
run_pinned_split cat "$SUB/c/served.json"
assert_exit "$RC" 0 "the remediated slot serves again"

# A repo slot has no custody to serve: content lives in git, addressed by the
# rev the slot records.
run_pinned_split cat "$SUB/handwritten.conf"
assert_exit "$RC" 1 "a repo slot refuses -- custody is a file-pin concept"
assert_eq "$(cat "$OUT")" "" "nothing reaches stdout"
assert_contains "$ERRF" "git" "the refusal names the repo-side equivalent"
assert_contains "$ERRF" "pinned slot" "and the resolver that gets you the rev"

run_pinned_split cat "$SUB/c/served.json" "$SUB/c/bare.txt"
assert_exit "$RC" 1 "cat takes exactly one path"
assert_eq "$(cat "$OUT")" "" "nothing reaches stdout"

# ---------------------------------------------------------------------------
say "S12b: rev (the repo record's verified reader)"
# ---------------------------------------------------------------------------
# cat's counterpart for repo slots, and the ONE surface a consumer that syncs
# a flake input from the pin may read the rev through. Same stdout contract
# as cat -- one line on 0, nothing in any failure case -- so every case runs
# the split-stream driver. The codes are the shared decade classes; the
# checkout gates nothing, so hand-written slots at non-repo paths answer.
mkdir -p "$SUB/r"
REV_A="1234567890abcdef1234567890abcdef12345678"
seed_rev "$SUB/r/plain.repo" "$REV_A"
REV_SLOT="$(slot_of "$SUB/r/plain.repo")"
ANS=""
run_pinned_split rev "$SUB/r/plain.repo"
assert_exit "$RC" 0 "a well-formed repo record answers -> 0"
assert_eq "$(cat "$OUT")" "$REV_A" "stdout is the rev, one line, undecorated"
assert_eq "$(cat "$ERRF")" "" "and stderr is silent on success"

# 16: a valid record with no declaration. Rev-only is a supported shape, so
# the code says so where an empty line could be spliced into a URL.
run_pinned_split rev "$SUB/r/plain.repo" --release
assert_exit "$RC" 16 "--release on a rev-only slot -> 16"
assert_eq "$(cat "$OUT")" "" "nothing reaches stdout"
assert_contains "$ERRF" "rev-only" "16 names the state"
assert_contains "$ERRF" "pinned declare" "16 names the remediation"

printf 'v1.2.3\n' > "$REV_SLOT/release"
chmod 640 "$REV_SLOT/release"
run_pinned_split rev "$SUB/r/plain.repo" --release
assert_exit "$RC" 0 "a declared release name answers -> 0"
assert_eq "$(cat "$OUT")" "v1.2.3" "stdout is the declared name, one line"
run_pinned_split rev --release "$SUB/r/plain.repo"
assert_exit "$RC" 0 "the flag reads the same before the path"
assert_eq "$(cat "$OUT")" "v1.2.3" "and answers the same"
run_pinned_split rev "$SUB/r/plain.repo"
assert_eq "$(cat "$OUT")" "$REV_A" "without --release the rev is still the answer"

# The declared-name grammar is enforced on READ as deploy enforces it: a
# record outside it refuses rather than reaching a sed expression.
printf 'v1 bad\n' > "$REV_SLOT/release"
run_pinned_split rev "$SUB/r/plain.repo" --release
assert_exit "$RC" 1 "a declaration outside the grammar -> 1"
assert_eq "$(cat "$OUT")" "" "nothing reaches stdout"
assert_contains "$ERRF" "invalid release name" "the refusal names the grammar"
printf 'v1.2.3\n' > "$REV_SLOT/release"

# 30 is the record's own ownership/mode invariant, on either file read.
chmod 660 "$REV_SLOT/release"
run_pinned_split rev "$SUB/r/plain.repo" --release
assert_exit "$RC" 30 "a group-writable release record -> 30"
assert_eq "$(cat "$OUT")" "" "nothing reaches stdout"
assert_contains "$ERRF" "group/other-writable" "30 names the invariant"
chmod 640 "$REV_SLOT/release"
chmod 660 "$REV_SLOT/rev.git"
run_pinned_split rev "$SUB/r/plain.repo"
assert_exit "$RC" 30 "a group-writable rev record -> 30"
assert_eq "$(cat "$OUT")" "" "nothing reaches stdout"
run_pinned_split rev "$SUB/r/plain.repo" --release
assert_exit "$RC" 30 "and --release refuses on the rev record before reading the name"
assert_eq "$(cat "$OUT")" "" "nothing reaches stdout"
chmod 640 "$REV_SLOT/rev.git"
run_pinned_split rev "$SUB/r/plain.repo"
assert_exit "$RC" 0 "the remediated slot answers again"

run_pinned_split rev "$SUB/r/never-pinned.repo"
assert_exit "$RC" 10 "no record for the path -> 10"
assert_eq "$(cat "$OUT")" "" "nothing reaches stdout"
assert_contains "$ERRF" "no slot" "10 names the state"

seed_tombstone "$SUB/r/retired.repo"
run_pinned_split rev "$SUB/r/retired.repo"
assert_exit "$RC" 13 "a tombstoned path -> 13"
assert_eq "$(cat "$OUT")" "" "nothing reaches stdout"
assert_contains "$ERRF" "no approved rev to serve" "13 says why there is nothing"

# A file slot has no rev: verify and cat are that record's readers.
run_pinned_split rev "$SUB/c/served.json"
assert_exit "$RC" 1 "a file slot refuses -- rev serves repo pins"
assert_eq "$(cat "$OUT")" "" "nothing reaches stdout"
assert_contains "$ERRF" "file slot" "the refusal names the kind"
assert_contains "$ERRF" "cat" "and the reader that serves it"

# 17: the record names another spelling of the path. read_rev ECHOES the
# digest on this rc for the ceremony's sake; a consumer must never see it.
seed_state "$SUB/r/respelled.repo" rev.git "$REV_A  $SUB/r/Respelled.repo"
run_pinned_split rev "$SUB/r/respelled.repo"
assert_exit "$RC" 17 "a record naming another spelling -> 17"
assert_eq "$(cat "$OUT")" "" "nothing reaches stdout -- the digest read_rev echoes is dropped"
assert_contains "$ERRF" "pinned review $SUB/r/respelled.repo" "17 names the repair ceremony"

seed_rev "$SUB/r/short.repo" "deadbeef"
run_pinned_split rev "$SUB/r/short.repo"
assert_exit "$RC" 1 "a short rev -> 1"
assert_eq "$(cat "$OUT")" "" "nothing reaches stdout"
assert_contains "$ERRF" "40 or 64 hex" "the refusal names the length invariant"

seed_rev "$SUB/r/corrupt.repo" "nothex"
run_pinned_split rev "$SUB/r/corrupt.repo"
assert_exit "$RC" 1 "a corrupt rev -> 1"
assert_eq "$(cat "$OUT")" "" "nothing reaches stdout"

seed_state "$SUB/r/hg.repo" rev.hg "$REV_A  $SUB/r/hg.repo"
run_pinned_split rev "$SUB/r/hg.repo"
assert_exit "$RC" 1 "an undeclared VCS -> 1"
assert_eq "$(cat "$OUT")" "" "nothing reaches stdout"
assert_contains "$ERRF" "unsupported VCS" "the refusal names the declaration"

seed_rev "$SUB/r/twice.repo" "$REV_A"
seed_pin "$SUB/r/twice.repo" "$(digest_of "$SUB/c/served.json")"
assert_eq "$(count_state "$(slot_of "$SUB/r/twice.repo")")" 2 "fixture: slot really holds two state files"
run_pinned_split rev "$SUB/r/twice.repo"
assert_exit "$RC" 1 "a malformed slot -> 1"
assert_eq "$(cat "$OUT")" "" "nothing reaches stdout"
assert_contains "$ERRF" "malformed slot" "the error names the malformation"

run_pinned_split rev "$SUB/r/plain.repo" "$SUB/r/short.repo"
assert_exit "$RC" 1 "rev takes exactly one path"
assert_eq "$(cat "$OUT")" "" "nothing reaches stdout"
run_pinned_split rev "$SUB/r/plain.repo" --emit
assert_exit "$RC" 1 "an unknown option is a usage error"
assert_eq "$(cat "$OUT")" "" "nothing reaches stdout"
run_pinned_split rev
assert_exit "$RC" 1 "no path is a usage error"
assert_eq "$(cat "$OUT")" "" "nothing reaches stdout"

# ---------------------------------------------------------------------------
say "S12c: signer path (the signers file a consumer verifies against)"
# ---------------------------------------------------------------------------
# The deployer's signed-release offer must verify candidate tags against the
# same file the signature ceremony will, without knowing where either tier
# keeps it. `signer path` answers with that file -- per-repo override when
# it exists, else the user tier's -- one line on stdout, or nothing and exit
# 1 when no such file exists (no signers is "no offer", never an error).
SP_USER="$PINNED_ROOT/$USERNAME/policy/allowed_signers"
rm -f "$SP_USER"
ANS=""
run_pinned_split signer path
assert_exit "$RC" 1 "no signers file anywhere -> 1"
assert_eq "$(cat "$OUT")" "" "nothing reaches stdout"
assert_contains "$ERRF" "no signers file" "the refusal names the state"

mkdir -p "$(dirname "$SP_USER")"
printf 'harness namespaces="git" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE\n' \
  > "$SP_USER"
chmod 640 "$SP_USER"
run_pinned_split signer path
assert_exit "$RC" 0 "the user tier's file answers -> 0"
assert_eq "$(cat "$OUT")" "$SP_USER" "stdout is the user tier's path, one line"

if [ "$GIT_OK" -eq 1 ]; then
  SP_SLOT="$(slot_of "$REPO_FIX")"
  rm -rf "$SP_SLOT/signers"
  run_pinned_split signer path --repo "$REPO_FIX"
  assert_exit "$RC" 0 "--repo with no per-repo override falls back to the user tier"
  assert_eq "$(cat "$OUT")" "$SP_USER" "and names the user tier's file"

  mkdir -p "$SP_SLOT/signers"
  printf 'harness namespaces="git" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE\n' \
    > "$SP_SLOT/signers/allowed_signers"
  chmod 640 "$SP_SLOT/signers/allowed_signers"
  run_pinned_split signer path --repo "$REPO_FIX"
  assert_exit "$RC" 0 "--repo with a per-repo override answers -> 0"
  assert_eq "$(cat "$OUT")" "$SP_SLOT/signers/allowed_signers" \
    "the per-repo file outranks the user tier, as the ceremony resolves it"

  rm -f "$SP_USER"
  run_pinned_split signer path --repo "$REPO_FIX"
  assert_exit "$RC" 0 "the per-repo file answers without a user tier"
  run_pinned_split signer path
  assert_exit "$RC" 1 "but the tier alone, without --repo, is still nothing -> 1"
  assert_eq "$(cat "$OUT")" "" "nothing reaches stdout"
  rm -rf "$SP_SLOT/signers"

  run_pinned_split signer path --repo "$REPO_FIX/no-such-subdir"
  assert_exit "$RC" 1 "a --repo that is not a directory is refused"
  assert_eq "$(cat "$OUT")" "" "nothing reaches stdout"
fi

run_pinned_split signer path --file "$SUB/whatever"
assert_exit "$RC" 1 "path takes only --repo"
assert_eq "$(cat "$OUT")" "" "nothing reaches stdout"
rm -f "$SP_USER"

# ---------------------------------------------------------------------------
say "S13: show (file rehearsal, repo re-display)"
# ---------------------------------------------------------------------------
# The repo branch re-displays what the pin NAMES and records nothing, so the
# slot is asserted byte-identical across a show -- names and contents, never
# mtimes (a show that only touched a timestamp would still be a write, but
# the invariant under test is that no state changes).
slot_snapshot() { # slot-dir -> one digest over every name and every byte in it
  { find "$1" | sort; find "$1" -type f | sort | xargs cat; } | shasum -a 256 | awk '{print $1}'
}

if [ "$GIT_OK" -eq 1 ]; then
  REPO_R="$FIX/reviewfix"
  mkdir -p "$REPO_R"
  bgit "$REPO_R" init -q
  printf 'alpha line\n' > "$REPO_R/r.txt"
  bgit "$REPO_R" add r.txt; bgit "$REPO_R" commit -q -m "r1 base"
  R_SLOT="$(slot_of "$REPO_R")"

  # Nothing to re-display before a ceremony has named something.
  ANS=""
  run_pinned show "$REPO_R"
  assert_exit "$RC" 1 "show of an unpinned repo refuses"
  assert_contains "$OUT" "show re-displays a pin; review it first: pinned review $REPO_R" \
    "the refusal names the missing pin and the remedy"
  assert_absent "$R_SLOT" "a refused show creates no slot dir"

  ANS='
y
'
  run_pinned review "$REPO_R"
  assert_exit "$RC" 0 "fixture: the repo is pinned at its base commit"
  R_PIN="$(rev_in "$R_SLOT/rev.git")"
  R_SNAP="$(slot_snapshot "$R_SLOT")"

  ANS=""
  run_pinned show "$REPO_R"
  assert_exit "$RC" 0 "show of a pinned repo exits 0"
  assert_contains "$OUT" "$R_PIN" "show prints the pinned hash"
  assert_contains "$OUT" "--- full tree (from object store) ---" "show displays the pinned tree"
  assert_contains "$OUT" "+alpha line" "the display carries the pinned content"
  assert_contains "$OUT" "live HEAD is at the pin" "HEAD == pin reads as such"
  assert_eq "$(slot_snapshot "$R_SLOT")" "$R_SNAP" "show writes nothing into the slot"

  # Past the pin: the orientation line counts, and the DISPLAY still shows the
  # pin -- content added after it must not appear anywhere in the display.
  printf 'beta line\n' >> "$REPO_R/r.txt"
  bgit "$REPO_R" commit -q -am "r2 second"
  ANS=""
  run_pinned show "$REPO_R"
  assert_exit "$RC" 0 "show with HEAD past the pin exits 0"
  assert_contains "$OUT" "live HEAD is 1 commit past the pin" "orientation counts the commits past the pin, singular"
  assert_contains "$OUT" "+alpha line" "the pinned content is still what is displayed"
  assert_missing "$OUT" "beta line" "content past the pin never reaches the display"
  assert_eq "$(slot_snapshot "$R_SLOT")" "$R_SNAP" "still no slot write"

  # A rewritten pin commit: HEAD is a different history, not a descendant.
  bgit "$REPO_R" reset -q --hard "$R_PIN"
  bgit "$REPO_R" commit -q --amend -m "r1 rewritten"
  ANS=""
  run_pinned show "$REPO_R"
  assert_exit "$RC" 0 "show against a rewritten history exits 0"
  assert_contains "$OUT" "does not descend from the pin" "a non-descending HEAD is named as such"
  assert_contains "$OUT" "+alpha line" "the pinned rev is still displayed from the object store"

  # A declared release name is part of what the pin says.
  printf 'v1.2.3\n' > "$R_SLOT/release"
  chmod 640 "$R_SLOT/release"
  ANS=""
  run_pinned show "$REPO_R"
  assert_exit "$RC" 0 "show with a declared tag exits 0"
  assert_contains "$OUT" "v1.2.3" "the declared tag is shown"
  assert_contains "$OUT" "(declared)" "and is labeled as declared, not verified"

  # The file ceremony's flags say nothing about a rev -- refused, not ignored.
  ANS=""
  run_pinned show "$REPO_R" --algo sha256
  assert_exit "$RC" 1 "--algo is refused on a repo"
  assert_contains "$OUT" "--algo/--length apply to the file display" "the refusal names the mode"
  run_pinned show "$REPO_R" --length 512
  assert_exit "$RC" 1 "--length is refused on a repo"
  assert_contains "$OUT" "--algo/--length apply to the file display" "same refusal for --length"

  # A directory with no repo of its own. WHICH refusal fires depends on the
  # scratch dir's own surroundings: outside any repo it is resolve_repo's "not
  # a usable git work tree", but a scratch dir that happens to sit inside some
  # other repository (a project-local .tmp/) makes git answer yes and the
  # work-tree-root refusal fires instead. Both are loud, and either is the
  # contract under test -- neither displays anything.
  mkdir -p "$FIX/notarepo"
  ANS=""
  run_pinned show "$FIX/notarepo"
  assert_exit "$RC" 1 "a directory with no pin of its own refuses"
  if grep -qE 'not a usable git work tree|not the work-tree root' "$OUT"; then
    ok "the refusal is resolve_repo's, never a display"
  else
    fail "unexpected refusal for a non-repo directory" "$(cat "$OUT")"
  fi
  assert_missing "$OUT" "--- full tree" "nothing is displayed for it"

  # A subdirectory of a real repo: a pin names the whole repo, so a slot
  # keyed on a subdir could only mislead (deploy matches inputs by root; a
  # root slot and a subdir slot could pin one repo at two revs). resolve_repo
  # refuses and names the root -- for every verb that resolves a repo.
  mkdir -p "$REPO_R/subdir"
  ANS=""
  run_pinned show "$REPO_R/subdir"
  assert_exit "$RC" 1 "a subdirectory of a repo refuses"
  assert_contains "$OUT" "not the work-tree root: $REPO_R/subdir" "the refusal names the subdir"
  assert_contains "$OUT" "name its root: $REPO_R" "and the root remediation"
  ANS=""
  run_pinned status "$REPO_R/subdir"
  assert_exit "$RC" 1 "status refuses the same subdirectory"
  assert_contains "$OUT" "not the work-tree root" "through the shared resolver"
else
  skip "S13" "no git fixture -- file cases below still run"
fi

# The file rehearsal is unchanged by the repo branch: a regular file still
# takes the hash-and-wrapper path, flags included.
printf 'hook body\n' > "$SUB/reviewme.sh"
ANS=""
run_pinned show "$SUB/reviewme.sh"
assert_exit "$RC" 0 "show of a regular file exits 0"
assert_contains "$OUT" "$(digest_of "$SUB/reviewme.sh")" "the file display prints the file's sha256"
assert_contains "$OUT" "hook body" "the reviewed bytes are displayed"
assert_contains "$OUT" "fail-closed wrapper" "the file display still emits the wrapper"
assert_eq "$(lines_before "$OUT" "--- exactly the bytes being hashed ---" 1)" "file:       $SUB/reviewme.sh|" \
  "the path stands on its file: row, and the section rule holds no value"
assert_contains "$OUT" "sha256:  $(digest_of "$SUB/reviewme.sh")" "the digest row keeps two spaces past its label"
run_pinned show "$SUB/reviewme.sh" --algo sha512
assert_exit "$RC" 0 "--algo still applies to the file display"
run_pinned show "$SUB/no-such-file"
assert_exit "$RC" 1 "a missing path is still a file-display refusal"
assert_contains "$OUT" "not a regular file" "and says so"

# ---------------------------------------------------------------------------
say "S14: rekey (re-key a record to a moved path)"
# ---------------------------------------------------------------------------
# rekey carries a record VERBATIM to the path its content moved to. The cases
# below are the two halves of that claim: what travels (record, annotations,
# tombstone at the old key) and what the machine refuses to move (anything it
# cannot prove the new path already holds).
mkdir -p "$SUB/mv"

# --- file happy path: the check line is re-named, the digest is not --------
printf 'moving bytes\n' > "$SUB/mv/from.txt"
MV_DIG="$(digest_of "$SUB/mv/from.txt")"
ANS='
y
'
run_pinned review --file "$SUB/mv/from.txt" --store
assert_exit "$RC" 0 "fixture: the file record exists"
MV_OLD_SLOT="$(slot_of "$SUB/mv/from.txt")"
mkdir -p "$SUB/mv/deeper"
mv "$SUB/mv/from.txt" "$SUB/mv/deeper/to.txt"
MV_NEW_SLOT="$(slot_of "$SUB/mv/deeper/to.txt")"
ANS='y
'
run_pinned rekey "$SUB/mv/from.txt" "$SUB/mv/deeper/to.txt"
assert_exit "$RC" 0 "a file record moves to the path its content moved to"
assert_contains "$OUT" "at the new path" "the ceremony states what the y buys"
assert_contains "$OUT" "rekey this record? [y/N]" "the question names its object with a noun"
assert_missing "$OUT" "$SUB/mv/deeper/to.txt? [y/N]" "and holds no path"
assert_contains "$OUT" "old:        gone  $SUB/mv/from.txt" "the old path's row puts its state in a column before it"
assert_contains "$OUT" "new:              $SUB/mv/deeper/to.txt" "and the new path's row leaves that column blank"
assert_contains "$OUT" "record:     pin.sha256  (file record)" "the record row carries the noun the question names"
assert_eq "$(grep -c -e "^old:" -e "^new:" -e "^from:" -e "^to:" "$OUT")" 2 \
  "the paths are not repeated: nothing but the consequence stands between them and the question"
assert_eq "$(lines_before "$OUT" "rekey this record?" 1)" \
  "so anything reappearing there refuses until it is approved on its own.|" \
  "the consequence stands directly above the question"
assert_contains "$OUT" "✓ re-keyed $MV_DIG: $MV_NEW_SLOT/pin.sha256" \
  "the result names what moved, then where its record now lives"
assert_contains "$OUT" "✓ tombstoned: $SUB/mv/from.txt" "and the old path, last"
assert_contains "$OUT" "the approved copy" "and names the annotations that travel"
assert_file "$MV_NEW_SLOT/pin.sha256" "the new slot holds the record"
assert_eq "$(cat "$MV_NEW_SLOT/pin.sha256")" "$MV_DIG  $SUB/mv/deeper/to.txt" \
          "the check line keeps the digest and names the NEW path"
assert_eq "$(count_state "$MV_NEW_SLOT")" 1 "the new slot holds exactly one state file"
if (cd / && shasum -a 256 -c "$MV_NEW_SLOT/pin.sha256" >/dev/null 2>&1); then
  ok "shasum -c still verifies the moved record at its new path"
else
  fail "shasum -c cross-check broke on the moved record"
fi
assert_file "$MV_NEW_SLOT/approved" "the stored witness traveled"
assert_eq "$(digest_of "$MV_NEW_SLOT/approved")" "$MV_DIG" "and it is the same approved bytes"
assert_file "$MV_OLD_SLOT/tombstone" "the old key is tombstoned, not deleted"
assert_contains "$MV_OLD_SLOT/tombstone" "moved to $SUB/mv/deeper/to.txt" \
                "the tombstone names where the record went"
assert_eq "$(count_state "$MV_OLD_SLOT")" 1 "the old slot holds exactly one state file"
assert_absent "$MV_OLD_SLOT/approved" "the old slot keeps no copy of content it no longer records"
ANS=""
run_pinned verify "$SUB/mv/deeper/to.txt"
assert_exit "$RC" 0 "the moved file verifies at its new path"
run_pinned verify "$SUB/mv/from.txt"
assert_exit "$RC" 0 "the old path verifies 0 while it stays gone (tombstoned)"
printf 'squatter\n' > "$SUB/mv/from.txt"
run_pinned verify "$SUB/mv/from.txt"
assert_exit "$RC" 13 "content reappearing at the old path fails closed (13)"
rm -f "$SUB/mv/from.txt"

# Both paths are the caller's own bytes: hidden characters show as escapes
# on every row and verdict, before sudo and after it, never raw.
printf 'hidden move\n' > "$SUB/mv/zw${ZW}from.txt"
ANS='
y
'
run_pinned review --file "$SUB/mv/zw${ZW}from.txt"
assert_exit "$RC" 0 "fixture: a record at a path holding a zero-width space"
mv "$SUB/mv/zw${ZW}from.txt" "$SUB/mv/zw${ZW}to.txt"
ANS=""
run_preview rekey "$SUB/mv/zw${ZW}from.txt" "$SUB/mv/zw${ZW}to.txt"
assert_contains "$OUT" "old:        gone  $SUB/mv/zw${BS}u{200B}from.txt" "the preview escapes the old path"
assert_contains "$OUT" "new:              $SUB/mv/zw${BS}u{200B}to.txt" "and the new one"
assert_contains "$OUT" "rekey '$SUB/mv/zw${BS}u{200B}from.txt' '$SUB/mv/zw${BS}u{200B}to.txt'" \
  "the sudo line escapes both paths too"
assert_missing "$OUT" "$ZW" "no raw zero-width space anywhere before sudo"
ANS='y
'
run_pinned rekey "$SUB/mv/zw${ZW}from.txt" "$SUB/mv/zw${ZW}to.txt"
assert_exit "$RC" 0 "rekey moves the record between paths holding zero-width spaces"
assert_contains "$OUT" "old:        gone  $SUB/mv/zw${BS}u{200B}from.txt" "the old path's row shows the escape"
assert_contains "$OUT" "new:              $SUB/mv/zw${BS}u{200B}to.txt" "and the new path's row"
assert_contains "$OUT" "✓ tombstoned: $SUB/mv/zw${BS}u{200B}from.txt" "and the verdict"
assert_missing "$OUT" "$ZW" "the raw character never reaches the screen"

# --- decline changes nothing ----------------------------------------------
printf 'declined move\n' > "$SUB/mv/dfrom.txt"
ANS='
y
'
run_pinned review --file "$SUB/mv/dfrom.txt"
assert_exit "$RC" 0 "fixture: the declined-move record exists"
DECL_OLD="$(slot_of "$SUB/mv/dfrom.txt")"
DECL_NEW="$(slot_of "$SUB/mv/dto.txt")"
mv "$SUB/mv/dfrom.txt" "$SUB/mv/dto.txt"
ANS='n
'
run_pinned rekey "$SUB/mv/dfrom.txt" "$SUB/mv/dto.txt"
assert_exit "$RC" 2 "declining the rekey exits 2"
assert_contains "$OUT" "both slots unchanged" "and says nothing moved"
assert_file "$DECL_OLD/pin.sha256" "the old record is untouched"
assert_absent "$DECL_OLD/tombstone" "no tombstone was written"
assert_absent "$DECL_NEW" "the new slot was never created"

# --- the refuse matrix -----------------------------------------------------
ANS=""
run_pinned rekey "$SUB/mv/dto.txt"
assert_exit "$RC" 1 "rekey with one path is usage (exit 1)"
assert_contains "$OUT" "usage: pinned" "and prints usage"
run_pinned rekey "$SUB/mv/dto.txt" "$SUB/mv/dto.txt"
assert_exit "$RC" 1 "old and new naming one path refuses"
assert_contains "$OUT" "name the same path" "the refusal says why"

printf 'still live\n' > "$SUB/mv/live.txt"
ANS='
y
'
run_pinned review --file "$SUB/mv/live.txt"
assert_exit "$RC" 0 "fixture: a record whose path is still live"
printf 'copy at the new path\n' > "$SUB/mv/live-copy.txt"
ANS=""
run_pinned rekey "$SUB/mv/live.txt" "$SUB/mv/live-copy.txt"
assert_exit "$RC" 1 "rekey refuses while the old path still exists"
assert_contains "$OUT" "has already moved" "the refusal names the premise"

run_pinned rekey "$SUB/mv/never-approved.txt" "$SUB/mv/live-copy.txt"
assert_exit "$RC" 1 "rekey refuses a path that was never approved"
assert_contains "$OUT" "never approved, so there is no record to re-key: " "and says there is no record to re-key"

seed_tombstone "$SUB/mv/retired.txt"
run_pinned rekey "$SUB/mv/retired.txt" "$SUB/mv/live-copy.txt"
assert_exit "$RC" 1 "rekey refuses a tombstoned record"
assert_contains "$OUT" "does not travel" "a tombstone is the old path's own history"

# An occupied new slot: records do not merge, in either direction.
printf 'occupant\n' > "$SUB/mv/occupied.txt"
printf 'mover\n' > "$SUB/mv/mover.txt"
ANS='
y
'
run_pinned review --file "$SUB/mv/occupied.txt"
ANS='
y
'
run_pinned review --file "$SUB/mv/mover.txt"
assert_exit "$RC" 0 "fixture: two records, both live"
MOVER_SLOT="$(slot_of "$SUB/mv/mover.txt")"
rm -f "$SUB/mv/mover.txt"
ANS=""
run_pinned rekey "$SUB/mv/mover.txt" "$SUB/mv/occupied.txt"
assert_exit "$RC" 1 "rekey refuses a new path that already has a record"
assert_contains "$OUT" "records do not merge" "the refusal names the rule"
assert_absent "$MOVER_SLOT/tombstone" "the old record is left alone"

# A state-free slot is not an empty one: `signer add --repo` leaves per-slot
# signer data behind, and a record landing on it would silently inherit them.
printf 'signer squat\n' > "$SUB/mv/signed-target.txt"
SIGNED_SLOT="$(slot_of "$SUB/mv/signed-target.txt")"
mkdir -p "$SIGNED_SLOT/signers"
printf 'harness@example.invalid ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE\n' \
  > "$SIGNED_SLOT/signers/allowed_signers"
chmod 640 "$SIGNED_SLOT/signers/allowed_signers"
ANS=""
run_pinned rekey "$SUB/mv/mover.txt" "$SUB/mv/signed-target.txt"
assert_exit "$RC" 1 "rekey refuses a signers-only slot at the new path"
assert_contains "$OUT" "per-slot signer data" "the refusal names the signer data by role"

# Content that is not what the record names, at the new path.
printf 'original bytes\n' > "$SUB/mv/drifter.txt"
ANS='
y
'
run_pinned review --file "$SUB/mv/drifter.txt"
assert_exit "$RC" 0 "fixture: the drift record exists"
DRIFT_SLOT="$(slot_of "$SUB/mv/drifter.txt")"
rm -f "$SUB/mv/drifter.txt"
printf 'different bytes\n' > "$SUB/mv/drifted-to.txt"
ANS=""
run_pinned rekey "$SUB/mv/drifter.txt" "$SUB/mv/drifted-to.txt"
assert_exit "$RC" 1 "rekey refuses content at the new path that is not what the record names"
assert_contains "$OUT" "is not what" "the refusal says the content does not answer to the record"
assert_absent "$DRIFT_SLOT/tombstone" "and nothing was written"
run_pinned rekey "$SUB/mv/drifter.txt" "$SUB/mv/absent-entirely.txt"
assert_exit "$RC" 1 "rekey refuses when nothing is at the new path"
assert_contains "$OUT" "not a regular file" "and says the new path is not a file"

# --- tolerated drift: the record still names this content ------------------
if command -v jq >/dev/null 2>&1; then
  # The declared keys' grant has to hold at rekey time exactly as at verify time,
  # so the ceremony's tolerance is the gate's tolerance and nothing else.
  seed_policy_user '[{"path":["model"]}]'
  printf '{\n  "model": "opus",\n  "keep": 1\n}\n' > "$SUB/mv/tol.json"
  TOL_DIG="$(digest_of "$SUB/mv/tol.json")"
  ANS='
y
'
  run_pinned review --file "$SUB/mv/tol.json" --ignore-json-key model --store
  assert_exit "$RC" 0 "fixture: a record that declares an ignored key, with custody"
  rm -f "$SUB/mv/tol.json"
  printf '{\n  "model": "sonnet",\n  "keep": 1\n}\n' > "$SUB/mv/tol-moved.json"
  TOL_NEW_SLOT="$(slot_of "$SUB/mv/tol-moved.json")"
  ANS='y
'
  run_pinned rekey "$SUB/mv/tol.json" "$SUB/mv/tol-moved.json"
  assert_exit "$RC" 0 "drift confined to a declared ignored key still moves"
  assert_contains "$OUT" "not byte-identical" "the ceremony says so loudly"
  assert_contains "$OUT" "model" "and names the key that drifted"
  assert_eq "$(cat "$TOL_NEW_SLOT/pin.sha256")" "$TOL_DIG  $SUB/mv/tol-moved.json" \
            "the record travels verbatim: the tolerated drift is NOT re-recorded"
  assert_file "$TOL_NEW_SLOT/ignored.json" "the declaration traveled"
  assert_eq "$(cat "$TOL_NEW_SLOT/ignored.json")" '[["model"]]' "byte for byte"
  ANS=""
  run_pinned verify "$SUB/mv/tol-moved.json"
  assert_exit "$RC" 5 "and the moved record answers 5 at its new path, as before the move"
else
  skip "S14 tolerated-drift cases" "no jq in the trusted PATH"
fi

# --- repo records ----------------------------------------------------------
if [ "$GIT_OK" -eq 1 ]; then
  mgit() { # repo git-args... -- scrubbed git against ONE named fixture repo
    local r="$1"; shift
    env -i PATH="$PATH" HOME=/var/empty \
      GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null \
      git -C "$r" -c init.defaultBranch=main -c user.name=harness \
      -c user.email=harness@example.invalid -c commit.gpgsign=false \
      -c core.hooksPath=/dev/null "$@"
  }
  MVR_OLD="$FIX/mvrepo-old"; MVR_NEW="$FIX/mvrepo-new"; MVR_OTHER="$FIX/mvrepo-other"
  mkdir -p "$MVR_OLD" "$MVR_OTHER"
  mgit "$MVR_OLD" init -q
  printf 'r1\n' > "$MVR_OLD/f"; mgit "$MVR_OLD" add f; mgit "$MVR_OLD" commit -q -m r1
  mgit "$MVR_OLD" tag v1
  MVR_HASH="$(mgit "$MVR_OLD" rev-parse 'HEAD^{commit}')"
  mgit "$MVR_OTHER" init -q
  printf 'o1\n' > "$MVR_OTHER/f"; mgit "$MVR_OTHER" add f; mgit "$MVR_OTHER" commit -q -m o1
  ANS='
y
'
  run_pinned review "$MVR_OLD" --tag v1
  assert_exit "$RC" 0 "fixture: the repo record exists, with a declared tag"
  # LABEL OWNERSHIP: `git HEAD:` is the live checkout's fact and `pinned:` is
  # the record's; a tag-selected revision is neither -- it is the candidate
  # under ceremony, and says so.
  assert_contains "$OUT" "candidate:" "a tag-selected revision is labeled candidate"
  assert_missing "$OUT" "commit:     $MVR_HASH  " "and the identity row no longer wears the ownerless commit label"
  MVR_OLD_SLOT="$(slot_of "$MVR_OLD")"
  MVR_NEW_SLOT="$(slot_of "$MVR_NEW")"
  # A per-slot signers override, the one annotation that lives in a subdir.
  mkdir -p "$MVR_OLD_SLOT/signers"
  printf 'harness@example.invalid ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE\n' \
    > "$MVR_OLD_SLOT/signers/allowed_signers"
  chmod 640 "$MVR_OLD_SLOT/signers/allowed_signers"

  # Refusals first -- they need the record still keyed to the old path.
  mv "$MVR_OLD" "$MVR_NEW"
  ANS=""
  run_pinned rekey "$MVR_OLD" "$MVR_OTHER"
  assert_exit "$RC" 1 "a repo record refuses a work tree whose object store lacks the pinned rev"
  assert_contains "$OUT" "not the repository the record names" "the refusal names the reason"
  mkdir -p "$MVR_NEW/subdir"
  run_pinned rekey "$MVR_OLD" "$MVR_NEW/subdir"
  assert_exit "$RC" 1 "a repo record refuses a path that is not the work-tree root"
  assert_contains "$OUT" "not the work-tree root" "through the shared resolver"
  run_pinned rekey "$MVR_OLD" "$SUB/mv/live-copy.txt"
  assert_exit "$RC" 1 "a repo record refuses a non-directory new path"
  assert_contains "$OUT" "moves to a work tree" "and says what a repo record moves to"
  assert_absent "$MVR_OLD_SLOT/tombstone" "no refusal wrote anything"

  ANS='y
'
  run_pinned rekey "$MVR_OLD" "$MVR_NEW"
  assert_exit "$RC" 0 "a repo record moves to the work tree that holds its rev"
  assert_eq "$(rev_in "$MVR_NEW_SLOT/rev.git")" "$MVR_HASH" "the rev travels verbatim"
  assert_eq "$(count_state "$MVR_NEW_SLOT")" 1 "the new slot holds exactly one state file"
  assert_eq "$(cat "$MVR_NEW_SLOT/release")" "v1" "the declared tag traveled"
  assert_file "$MVR_NEW_SLOT/signers/allowed_signers" "the per-slot signers traveled"
  assert_contains "$MVR_NEW_SLOT/signers/allowed_signers" "harness@example.invalid" "with their content"
  assert_file "$MVR_OLD_SLOT/tombstone" "the old key is tombstoned"
  assert_contains "$MVR_OLD_SLOT/tombstone" "moved to $MVR_NEW" "naming where the record went"
  assert_absent "$MVR_OLD_SLOT/release" "the old slot's declared name went with the record"
  assert_absent "$MVR_OLD_SLOT/signers" "and so did its signers"
  ANS=""
  run_pinned status "$MVR_NEW"
  assert_exit "$RC" 0 "status at the new path exits 0"
  assert_contains "$OUT" "HEAD is approved" "and reports the moved record as approved"
else
  skip "S14 repo cases" "no git fixture"
fi

# ---------------------------------------------------------------------------
say "S16: the frozen syslog vocabulary"
# ---------------------------------------------------------------------------
# The audit log is append-only, so its action tags are FROZEN NOUNS, not UI
# copy: a tag renamed to follow a verb splits the history into eras that no
# single query spans. The log already carries one such scar (the display verb
# logged review before 2026-08-13 and show after), which is why the ceremony
# tags stayed approve/approve-file through the approve->review rename -- see
# the comment above log_action in the script. This reads the set straight
# from the source's call sites: a new or renamed tag fails HERE, and the fix
# for a legitimate addition is editing the list below, a diff that says out
# loud that the log's vocabulary is changing.
#
# ADDED 2026-08-30: respell, when a review renames a slot directory whose
# name no longer encodes the path its record names. It is a structural change
# to root-owned state that the operator did not ask for, so it earns an entry
# a later query can find without anyone having watched the screen.
LOG_TAGS="$(grep -v '^[[:space:]]*#' "$SRC" \
  | grep -o 'log_action "\{0,1\}[A-Za-z][A-Za-z0-9$_-]*' \
  | sed 's/^log_action "\{0,1\}//' | LC_ALL=C sort -u | tr '\n' ' ')"
assert_eq "$LOG_TAGS" \
  'approve approve-file declare ignorable-$sub mv respell setup show sign signer-add signer-remove tombstone ' \
  "the syslog action tags are exactly the frozen set (see log_action's comment)"

# ---------------------------------------------------------------------------
say "S17: setup's interpreter guard"
# ---------------------------------------------------------------------------
# setup writes a sudoers Digest_Spec over the INSTALLED script's bytes -- and
# sudo hands the root process the caller's PATH, so an `env` shebang on that
# installed copy would let the invoker's environment choose which bash runs
# as root, with the digest none the wiser. The script's own line 1 names
# /bin/bash, so a verbatim install is already safe; verify_interpreter_pin is
# the belt-and-braces check for an install that predates the pinning or was
# hand-edited, and it refuses at provisioning time. It is driven through the
# PROBE here (setup itself needs real root, see the coverage gaps at the
# top), so these cases exercise the guard's own logic; the last assertion
# pins its position in do_setup, which is the half the probe cannot reach.
INTERP="$FIX/interp"
mkdir -p "$INTERP"

# A stand-in for a pinned interpreter. The stub widens the owner allowlist to
# the harness user, so a 755 fixture file is what verify_root_owned_path calls
# root-owned here; the MODE half of the check stays real (see the 777 case).
GOOD_BASH="$INTERP/bin-bash"
: > "$GOOD_BASH"; chmod 755 "$GOOD_BASH"
LOOSE_BASH="$INTERP/loose-bash"
: > "$LOOSE_BASH"; chmod 777 "$LOOSE_BASH"

write_shebang() { # name first-line -> path of a fixture "install"
  printf '%s\ntrue\n' "$2" > "$INTERP/$1"
  printf '%s\n' "$INTERP/$1"
}

run_probe verify_interpreter_pin "$(write_shebang env.sh '#!/usr/bin/env bash')"
assert_exit "$RC" 1 "env shebang: refused"
assert_contains "$ERRF" "an env shebang: #!/usr/bin/env bash" \
  "env shebang: says what it found, last"
assert_contains "$ERRF" "        file:  $INTERP/env.sh" "and names the file on its own row"
assert_contains "$ERRF" "The sudoers digest pins this script's bytes, not its interpreter, and" \
  "env shebang: says why the digest does not cover it"
assert_contains "$ERRF" "Reinstall from a current checkout -- its first line already names an" \
  "env shebang: says how to fix it"

# Any path ending in /env is the same PATH-search delegator, wherever it sits.
run_probe verify_interpreter_pin "$(write_shebang env2.sh '#!/run/current-system/sw/bin/env bash')"
assert_exit "$RC" 1 "env under another prefix: refused"
assert_contains "$ERRF" "an env shebang: " "env under another prefix: same refusal"

run_probe verify_interpreter_pin "$(write_shebang rel.sh '#!bash')"
assert_exit "$RC" 1 "relative interpreter: refused"
assert_contains "$ERRF" "a relative interpreter: #!bash" \
  "relative interpreter: says what it found"

run_probe verify_interpreter_pin "$(write_shebang none.sh 'no shebang at all')"
assert_exit "$RC" 1 "no shebang: refused"
assert_contains "$ERRF" "no shebang, so its interpreter is whatever executes it" "no shebang: says what it found"

printf '' > "$INTERP/empty.sh"
run_probe verify_interpreter_pin "$INTERP/empty.sh"
assert_exit "$RC" 1 "empty file: refused"
assert_contains "$ERRF" "no shebang, so its interpreter is whatever executes it" "empty file: refused as shebang-less"

run_probe verify_interpreter_pin "$INTERP/no-such-file.sh"
assert_exit "$RC" 1 "missing install target: refused"
assert_contains "$ERRF" "not a regular file, so its interpreter cannot be read: $INTERP/no-such-file.sh" \
  "missing install target: says what it found, the path last"

# The interpreter must survive the ownership walk too: a world-writable one
# is swappable, so pinning its path buys nothing.
run_probe verify_interpreter_pin "$(write_shebang loose.sh "#!$LOOSE_BASH")"
assert_exit "$RC" 1 "world-writable interpreter: refused"
assert_contains "$ERRF" "mode 777, expected 755 or stricter: " "world-writable interpreter: the mode check fired"
assert_contains "$ERRF" "an interpreter that is not root-owned: " \
  "world-writable interpreter: the guard says why it matters"

run_probe verify_interpreter_pin "$(write_shebang gone.sh '#!/nonexistent/bin/bash')"
assert_exit "$RC" 1 "absolute but absent interpreter: refused"
assert_contains "$ERRF" "an interpreter that is not root-owned: " \
  "absent interpreter: fails closed like any unverifiable path"

# The passing shape: absolute, root-owned, no env in sight, and -p.
assert_eq "$(head -n1 "$SRC")" "#!/bin/bash -p" "the script ships its interpreter with -p"
run_probe verify_interpreter_pin "$(write_shebang good.sh "#!$GOOD_BASH -p")"
assert_exit "$RC" 0 "absolute root-owned interpreter and -p: passes the guard"
assert_eq "$(wc -c <"$ERRF" | tr -d ' ')" "0" "passing install says nothing"

# Without -p, bash reads BASH_ENV, SHELLOPTS, BASHOPTS and imported
# functions from the invoker's environment before line 2: refused.
run_probe verify_interpreter_pin "$(write_shebang bare.sh "#!$GOOD_BASH")"
assert_exit "$RC" 1 "no -p: refused"
assert_contains "$ERRF" "a first line that is not exactly its interpreter and -p: #!$GOOD_BASH" \
  "no -p: says what it found, last"
assert_contains "$ERRF" "        file:  $INTERP/bare.sh" "no -p: names the file on its own row"
assert_contains "$ERRF" "Without -p, bash runs \$BASH_ENV, applies SHELLOPTS and BASHOPTS, and" \
  "no -p: says what the flag stops"
assert_contains "$ERRF" "#!/bin/bash -p -- or make this install's first line its interpreter's" \
  "no -p: says how to fix it"

# Only the exact spelling passes: the kernel hands the argument over as one
# opaque word. Leading blanks, another flag, a second argument, doubled or
# trailing blanks and a CR are all refused -- while the interpreter is still
# judged by its path, so each of these reaches the -p check, not another.
for s17 in "blank.sh|#!  $(printf '\t')$GOOD_BASH -p" "other.sh|#!$GOOD_BASH -e" \
           "two.sh|#!$GOOD_BASH -p -e" "double.sh|#!$GOOD_BASH  -p" \
           "trail.sh|#!$GOOD_BASH -p " "cr.sh|#!$GOOD_BASH -p$(printf '\r')"; do
  run_probe verify_interpreter_pin "$(write_shebang "${s17%%|*}" "${s17#*|}")"
  assert_exit "$RC" 1 "not exactly the interpreter and -p (${s17%%|*}): refused"
  assert_contains "$ERRF" "        file:  $INTERP/${s17%%|*}" "as the -p shape, naming the file (${s17%%|*})"
  assert_contains "$ERRF" "a first line that is not exactly its interpreter and -p: " \
    "and by the -p check (${s17%%|*})"
done

# ...and a path that merely CONTAINS env is not an env shebang.
ENVDIR="$INTERP/envs"
mkdir -p "$ENVDIR"
: > "$ENVDIR/bash"; chmod 755 "$ENVDIR/bash"
run_probe verify_interpreter_pin "$(write_shebang good3.sh "#!$ENVDIR/bash -p")"
assert_exit "$RC" 0 "an interpreter under a dir named envs: passes (not an env shebang)"

# The call site: the guard must run BEFORE setup computes the digest it would
# pin. A probe cannot reach do_setup (real root), so its position is asserted
# in the source -- moving the guard after the digest would be a silent regression.
GUARD_LINE="$(grep -n '^  verify_interpreter_pin "\$target" || exit 1$' "$SRC" | cut -d: -f1)"
DIGEST_LINE="$(grep -n '^  digest="\$(scrubbed shasum ' "$SRC" | cut -d: -f1)"
if [ -n "$GUARD_LINE" ] && [ -n "$DIGEST_LINE" ] && [ "$GUARD_LINE" -lt "$DIGEST_LINE" ]; then
  ok "setup runs the interpreter guard before it computes the sudoers digest"
else
  fail "setup runs the interpreter guard before it computes the sudoers digest" "guard='$GUARD_LINE' digest='$DIGEST_LINE'"
fi

# ---------------------------------------------------------------------------
say "S18: --version"
# ---------------------------------------------------------------------------
# The version answers about the file itself, so it must not depend on any
# state the verbs below it read -- it is served at the dispatch, and the
# string is the release the tag names.
SRC_VERSION="$(sed -n 's/^PINNED_VERSION="\(.*\)"$/\1/p' "$SRC" | head -n1)"
case "$SRC_VERSION" in
  [0-9]*.[0-9]*.[0-9]*) ok "the declared version is a semver triple ($SRC_VERSION)" ;;
  *) fail "the declared version is a semver triple" "got '$SRC_VERSION'" ;;
esac
ANS=""
run_pinned --version
assert_exit "$RC" 0 "--version exits 0"
assert_eq "$(cat "$OUT")" "pinned $SRC_VERSION" "--version prints the constant the script declares"

ANS=""
run_pinned
assert_exit "$RC" 1 "no argv is usage"
assert_contains "$OUT" "--version" "usage lists the flag"

# Help that was asked for goes to stdout and exits 0, as the action or
# right after one; it is served before a verb could read --help as a path
# (slot printed basename and dirname errors, then a slot for the cwd).
ERRF="$FIX/help.err"
for argv in "--help" "-h" "slot --help" "verify -h" "review --help"; do
  ANS=""
  # shellcheck disable=SC2086  -- argv is split on purpose
  run_pinned_split $argv
  if [ "$RC" -eq 0 ] && grep -q '^usage: pinned <action>' "$OUT" && [ ! -s "$ERRF" ]; then
    ok "pinned $argv: usage on stdout, nothing on stderr, exit 0"
  else
    fail "pinned $argv: usage on stdout, nothing on stderr, exit 0" "rc=$RC stderr=$(head -c 200 "$ERRF")"
  fi
done

# An operand that starts with - is an unknown option, never a path: a
# mistyped flag must not silently get a slot.
ANS=""
RC=0
( cd "$FIX" && "$STUB" slot -x-missing >"$OUT" 2>"$ERRF" ) || RC=$?
if [ "$RC" -eq 1 ] && [ ! -s "$OUT" ] && grep -q 'unknown slot option' "$ERRF"; then
  ok "slot refuses an operand starting with - as an unknown option"
else
  fail "slot refuses an operand starting with - as an unknown option" "rc=$RC out=$(head -c 200 "$OUT") err=$(head -c 200 "$ERRF")"
fi

# After --, a path that starts with - is a path: slot names its slot, no
# tool error (readlink, basename and dirname get -- too).
RC=0
( cd "$FIX" && "$STUB" slot -- -x-missing >"$OUT" 2>"$ERRF" ) || RC=$?
if [ "$RC" -eq 0 ] && grep -q -- '-x-missing$' "$OUT" && [ ! -s "$ERRF" ]; then
  ok "slot -- PATH names the slot of a path starting with -"
else
  fail "slot -- PATH names the slot of a path starting with -" "rc=$RC out=$(head -c 200 "$OUT") err=$(head -c 200 "$ERRF")"
fi

# ---------------------------------------------------------------------------
say "S19: respelled paths (the case-only rename repair)"
# ---------------------------------------------------------------------------
# On a case-insensitive volume a case-only rename (staticdrop -> StaticDrop)
# leaves both spellings resolving to ONE file and ONE slot directory, whose
# record still names the old spelling. verify must refuse (byte-exact path
# identity is load-bearing) but with its own exit and a named way out;
# review --file is that way out, and it also renames the slot directory so
# listings decode the path the record names. rekey cannot express this move
# (old and new canonicalize to one path) and is deliberately untouched.
#
# The alias-dependent cases only exist on a case-insensitive filesystem, so
# they are gated on a probe of the fixture volume; the record-vs-path
# contract itself is filesystem-independent and always runs.
CASEFOLD_OK=0
mkdir -p "$FIX/casefold"
printf 'x\n' > "$FIX/casefold/lower"
[ -e "$FIX/casefold/LOWER" ] && CASEFOLD_OK=1

# read_pin_record's two refusal codes, driven directly: 2 is "well-formed
# record, another path" (reviewable), 1 is corruption (hand-repair). Callers
# that only test nonzero keep refusing both.
mkdir -p "$SUB/rp"
printf 'record probe\n' > "$SUB/rp/subject.txt"
RP_DIGEST="$(digest_of "$SUB/rp/subject.txt")"
printf '%s  %s\n' "$RP_DIGEST" "$SUB/rp/subject.txt" > "$FIX/recfile"
RC=0; "$PROBE" read_pin_record "$FIX/recfile" sha256 "$SUB/rp/subject.txt" >"$OUT" 2>&1 || RC=$?
assert_exit "$RC" 0 "read_pin_record: a record naming the asked path passes"
RC=0; "$PROBE" read_pin_record "$FIX/recfile" sha256 "$SUB/rp/other.txt" >"$OUT" 2>&1 || RC=$?
assert_exit "$RC" 2 "read_pin_record: a record naming another path returns 2, not 1"
printf 'zzzz  %s\n' "$SUB/rp/subject.txt" > "$FIX/recfile"
RC=0; "$PROBE" read_pin_record "$FIX/recfile" sha256 "$SUB/rp/subject.txt" >"$OUT" 2>&1 || RC=$?
assert_exit "$RC" 1 "read_pin_record: a corrupt digest still returns 1"

# slot_name_actual: the narrow detector. It only ever reports a directory
# the filesystem ALREADY resolves onto the asked-about name, same parent --
# it never decides that two names are one file.
mkdir -p "$SUB/sna/parent/inner"
assert_eq "$("$PROBE" slot_name_actual "$SUB/sna/parent/inner")" "" \
  "slot_name_actual: the on-disk spelling reports nothing"
assert_eq "$("$PROBE" slot_name_actual "$SUB/sna/parent/absent")" "" \
  "slot_name_actual: a missing directory reports nothing"
if [ "$CASEFOLD_OK" -eq 1 ]; then
  assert_eq "$("$PROBE" slot_name_actual "$SUB/sna/parent/INNER")" "$SUB/sna/parent/inner" \
    "slot_name_actual: an aliased spelling reports the on-disk one"
  assert_eq "$("$PROBE" slot_name_actual "$SUB/sna/PARENT/inner")" "" \
    "slot_name_actual: a respelled parent is out of scope (a different slot, rekey territory)"

  # ...AND THROUGH A SYMLINKED STATE ROOT, which is the shape the live tree
  # actually has: PINNED_ROOT is under /var, and /var is a symlink to
  # /private/var on macOS. readlink -f canonicalizes the whole path, so the
  # resolved slot and the asked-about one differ in their PREFIX for every
  # slot on the machine -- the repair used to compare raw parents and threw
  # every case away. The rest of this section passes with or without that
  # bug, because the fixture root is built with `pwd -P`; this pair is the
  # only thing that sees it.
  mkdir -p "$SUB/snareal/parent/inner"
  ln -s "$SUB/snareal" "$SUB/snalink"
  assert_eq "$("$PROBE" slot_name_actual "$SUB/snalink/parent/INNER")" \
    "$SUB/snalink/parent/inner" \
    "slot_name_actual: an aliased spelling is found through a symlinked root"
  assert_eq "$("$PROBE" slot_name_actual "$SUB/snalink/parent/inner")" "" \
    "slot_name_actual: a symlinked prefix alone is not a respelling"
fi

# verify: a record naming another path is exit 17 with the ceremony named --
# refused either way (nothing widens), but no longer a dead end. This half
# of the contract is filesystem-independent.
mkdir -p "$SUB/rs"
printf 'unrelated record\n' > "$SUB/rs/other.txt"
seed_state "$SUB/rs/other.txt" pin.sha256 "$(digest_of "$SUB/rs/other.txt")  $SUB/rs/somewhere-else.txt"
run_pinned verify "$SUB/rs/other.txt"
assert_exit "$RC" 17 "verify: a record naming another path -> 17"
assert_contains "$OUT" "record names:  $SUB/rs/somewhere-else.txt" "the refusal states both paths, each on its row"
assert_contains "$OUT" "path:          $SUB/rs/other.txt" "the path asked about too"
assert_contains "$OUT" "review --file" "the refusal names the ceremony out"

# ... and review --file is the repair: the record is re-stated for the path
# as it is now spelled, through the full ceremony.
ANS='y
'
run_pinned review --file "$SUB/rs/other.txt"
assert_exit "$RC" 0 "review --file repairs a record naming another path"
assert_contains "$OUT" "this approval re-states the record, which names another path: $SUB/rs/somewhere-else.txt" \
  "the note states the stale path before the confirm, last on its row"
assert_missing "$OUT" "already approved" \
  "identical bytes do not short-circuit while the recorded path disagrees"
assert_eq "$(cat "$(slot_file_of "$SUB/rs/other.txt" pin.sha256)")" \
          "$(digest_of "$SUB/rs/other.txt")  $SUB/rs/other.txt" \
          "the repaired record names the live path"
run_pinned verify "$SUB/rs/other.txt"
assert_exit "$RC" 0 "the repaired record verifies"
ANS=""
run_pinned review --file "$SUB/rs/other.txt"
assert_contains "$OUT" "already approved" "a clean slot short-circuits again"

if [ "$CASEFOLD_OK" -eq 1 ]; then
  # The live incident's exact shape: file on disk respelled, slot seeded
  # under the former spelling (the fs aliases both encodings onto one dir),
  # record naming the former spelling.
  printf 'renamed content\n' > "$SUB/rs/Renamed.txt"
  seed_state "$SUB/rs/renamed.txt" pin.sha256 \
    "$(digest_of "$SUB/rs/Renamed.txt")  $SUB/rs/renamed.txt"
  run_pinned verify "$SUB/rs/Renamed.txt"
  assert_exit "$RC" 17 "verify: a case-respelled record -> 17"
  assert_contains "$OUT" "case changed on disk" "the refusal diagnoses the respelling"

  ANS='y
'
  run_pinned review --file "$SUB/rs/Renamed.txt"
  assert_exit "$RC" 0 "review --file repairs the case-respelled record"
  assert_contains "$OUT" "which names another path: $SUB/rs/renamed.txt" "the note names the stale spelling"
  assert_contains "$OUT" "slot renamed:" "the slot directory rename is announced"
  assert_eq "$(cat "$(slot_file_of "$SUB/rs/Renamed.txt" pin.sha256)")" \
            "$(digest_of "$SUB/rs/Renamed.txt")  $SUB/rs/Renamed.txt" \
            "the record now names the on-disk spelling"
  RS_SLOT="$(slot_of "$SUB/rs/Renamed.txt")"
  assert_eq "$(basename "$(ondisk_path "$RS_SLOT")")" "$(basename "$RS_SLOT")" \
    "the slot directory wears the recorded spelling"
  run_pinned verify "$SUB/rs/Renamed.txt"
  assert_exit "$RC" 0 "the repaired pin verifies"
  ANS=""
  run_pinned review --file "$SUB/rs/Renamed.txt"
  assert_contains "$OUT" "already approved" "the repaired slot short-circuits again"

  # A decline leaves EVERYTHING as it was: record bytes and directory name.
  printf 'kept content\n' > "$SUB/rs/Keep.txt"
  seed_state "$SUB/rs/keep.txt" pin.sha256 \
    "$(digest_of "$SUB/rs/Keep.txt")  $SUB/rs/keep.txt"
  ANS='n
'
  run_pinned review --file "$SUB/rs/Keep.txt"
  assert_contains "$OUT" "declined; record unchanged" "a decline is a normal outcome"
  assert_missing "$OUT" "slot renamed:" "a decline renames nothing"
  assert_eq "$(cat "$(slot_file_of "$SUB/rs/Keep.txt" pin.sha256)")" \
            "$(digest_of "$SUB/rs/Keep.txt")  $SUB/rs/keep.txt" \
            "a decline leaves the stale record byte-identical"
  assert_eq "$(basename "$(ondisk_path "$(slot_of "$SUB/rs/Keep.txt")")")" \
            "$(basename "$(slot_of "$SUB/rs/keep.txt")")" \
            "a decline leaves the directory under its old name"

  # Record already repaired but the DIRECTORY still stale (a hand-fixed
  # record leaves exactly this): verify passes, and review still offers the
  # rename rather than short-circuiting past it.
  printf 'dirfix\n' > "$SUB/rs/Dirfix.txt"
  seed_state "$SUB/rs/dirfix.txt" pin.sha256 \
    "$(digest_of "$SUB/rs/Dirfix.txt")  $SUB/rs/Dirfix.txt"
  run_pinned verify "$SUB/rs/Dirfix.txt"
  assert_exit "$RC" 0 "a correct record verifies through a stale-named slot"
  ANS='y
'
  run_pinned review --file "$SUB/rs/Dirfix.txt"
  assert_missing "$OUT" "already approved" "a stale directory name defeats the short-circuit"
  assert_contains "$OUT" "this approval renames the slot directory, which wears another spelling: " \
    "the note names the rename before the confirm, the spelling last"
  assert_contains "$OUT" "slot renamed:" "and the rename is announced"
  DF_SLOT="$(slot_of "$SUB/rs/Dirfix.txt")"
  assert_eq "$(basename "$(ondisk_path "$DF_SLOT")")" "$(basename "$DF_SLOT")" \
    "the directory now wears the recorded spelling"

  # REPO slots: a rev record names no path, so the directory name is the
  # only record of what the pin covers -- and "already pinned" must not
  # hide the repair, in the preview OR the ceremony.
  CSREPO="$FIX/csfix/Repo"
  mkdir -p "$CSREPO"
  csgit() { # scrubbed git against this fixture repo ONLY (never cwd)
    env -i PATH="$PATH" HOME=/var/empty \
      GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null \
      git -C "$CSREPO" -c init.defaultBranch=main -c user.name=harness \
      -c user.email=harness@example.invalid -c commit.gpgsign=false \
      -c core.hooksPath=/dev/null "$@"
  }
  if csgit init -q >/dev/null 2>&1 \
     && [ "$(csgit rev-parse --show-toplevel 2>/dev/null)" = "$CSREPO" ]; then
    printf 'fixture\n' > "$CSREPO/f.txt"
    csgit add f.txt >/dev/null
    csgit commit -q -m "fixture commit" >/dev/null
    CS_HASH="$(csgit rev-parse 'HEAD^{commit}')"
    seed_rev "$FIX/csfix/repo" "$CS_HASH"
    # Both halves of the invariant are stale here (record AND directory
    # name), and status -- the repo answer surface -- says so for each.
    ANS=""
    run_pinned status "$CSREPO"
    assert_exit "$RC" 0 "status of a case-respelled repo answers rather than refusing"
    assert_contains "$OUT" "✗ names another spelling, review re-states it: $FIX/csfix/repo" \
      "status reports the stale record, the spelling last"
    assert_contains "$OUT" "✗ still another spelling, review renames it: " \
      "status reports the stale directory name, the name last"
    assert_contains "$OUT" "$CS_HASH" "and still shows the pin"
    # (list cannot see this shape: record and directory still agree with
    # EACH OTHER on the former spelling, and the listing never asks the
    # filesystem about the live path -- that is status's and review's job.)
    # The PREVIEW must not short-circuit past the repair: an already-pinned
    # repo whose slot wears a former spelling still needs its ceremony, and
    # the preview says why before asking for authentication.
    ANS='
'
    run_preview review "$CSREPO"
    assert_exit "$RC" 97 "the stale-named repo reaches the elevation despite being at its pin"
    assert_missing "$OUT" "nothing to approve" \
      "an already-pinned repo with a stale slot name is not a no-op"
    assert_contains "$OUT" "former spelling" \
      "the preview says why this repo still needs its ceremony"
    ANS=""
    run_pinned review "$CSREPO"
    assert_exit "$RC" 0 "review of an already-pinned repo with a stale slot name succeeds"
    assert_contains "$OUT" "slot renamed:" "the ceremony renames the slot at entry"
    assert_contains "$OUT" "record re-stated, same rev:" "and re-states the record for the current spelling"
    assert_contains "$OUT" "already pinned" "and still reports the pin as the no-op it is"
    CS_SLOT="$(slot_of "$CSREPO")"
    assert_eq "$(basename "$(ondisk_path "$CS_SLOT")")" "$(basename "$CS_SLOT")" \
      "the repo slot wears the current spelling"
    assert_eq "$(cat "$CS_SLOT/rev.git")" "$CS_HASH  $CSREPO" \
      "the record keeps its rev and names the current spelling"
    run_pinned status "$CSREPO"
    assert_exit "$RC" 0 "status of the repaired repo answers"
    assert_missing "$OUT" "names another spelling" "and reports no stale record"
    assert_missing "$OUT" "still another spelling" "and no stale directory name"
    ANS=""
    run_preview review "$CSREPO"
    assert_exit "$RC" 0 "a repaired repo slot is an ordinary pre-auth no-op again"
    assert_contains "$OUT" "nothing to approve" "costing no authentication"
    assert_missing "$OUT" "former spelling" "with nothing left to repair"
  else
    fail "case-respell git fixture init failed -- run this harness with the sandbox OFF"
  fi
else
  say "(case-sensitive fixture volume: alias-dependent cases skipped)"
fi

# ONE RECORD GRAMMAR (`<hex>  <path>`), filesystem-independent. rev records
# name their path like pin records do, through the one reader, so a repo
# record naming another path is DETECTABLE from the record itself -- status
# and list report it, review re-states it -- and a bare hash (the former
# shape, converted one-shot at deploy) is simply malformed: no fallback reader.
mkdir -p "$SUB/rr"
RR_HASH=1234567890abcdef1234567890abcdef12345678
seed_state "$SUB/rr/dir" rev.git "$RR_HASH  $SUB/rr/dir"
RC=0; POUT="$("$PROBE" read_rev "$(slot_of "$SUB/rr/dir")" "$SUB/rr/dir" 2>"$ERRF")" || RC=$?
assert_exit "$RC" 0 "read_rev: a record naming the asked path passes"
assert_eq "$POUT" "$RR_HASH" "and echoes the rev"
RC=0; POUT="$("$PROBE" read_rev "$(slot_of "$SUB/rr/dir")" "$SUB/rr/other" 2>"$ERRF")" || RC=$?
assert_exit "$RC" 2 "read_rev: a record naming another path returns 2, not 1"
assert_eq "$POUT" "$RR_HASH" "and STILL echoes the rev (the ceremony re-states it)"
assert_contains "$ERRF" "record names:  $SUB/rr/dir" "the refusal states both paths, each on its row"
assert_contains "$ERRF" "path:          $SUB/rr/other" "the asked-about one too"
seed_state "$SUB/rr/bare" rev.git "$RR_HASH"
RC=0; POUT="$("$PROBE" read_rev "$(slot_of "$SUB/rr/bare")" "$SUB/rr/bare" 2>"$ERRF")" || RC=$?
assert_exit "$RC" 1 "read_rev: a bare hash (no path field) is malformed, not a lenient read"
assert_eq "$POUT" "" "and echoes nothing"
assert_contains "$ERRF" "naming no path" "the refusal names the missing field"
seed_state "$SUB/rr/short" rev.git "deadbeef  $SUB/rr/short"
RC=0; POUT="$("$PROBE" read_rev "$(slot_of "$SUB/rr/short")" "$SUB/rr/short" 2>"$ERRF")" || RC=$?
assert_exit "$RC" 1 "read_rev: a wrong-length rev is malformed"
assert_contains "$ERRF" "40 or 64 hex" "and the refusal names git's two lengths"

# A REPO whose record names another path, on any filesystem: status and
# list report it, deploy-side readers refuse it, and review re-states it at
# entry -- before the already-pinned short-circuit, which then reports the
# no-op the pin is.
RRREPO="$FIX/rrs/repo"
mkdir -p "$RRREPO"
rrgit() { # scrubbed git against this fixture repo ONLY (never cwd)
  env -i PATH="$PATH" HOME=/var/empty \
    GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null \
    git -C "$RRREPO" -c init.defaultBranch=main -c user.name=harness \
    -c user.email=harness@example.invalid -c commit.gpgsign=false \
    -c core.hooksPath=/dev/null "$@"
}
if rrgit init -q >/dev/null 2>&1 \
   && [ "$(rrgit rev-parse --show-toplevel 2>/dev/null)" = "$RRREPO" ]; then
  printf 'fixture\n' > "$RRREPO/f.txt"
  rrgit add f.txt >/dev/null
  rrgit commit -q -m "fixture commit" >/dev/null
  RR_REPO_HASH="$(rrgit rev-parse 'HEAD^{commit}')"
  seed_state "$RRREPO" rev.git "$RR_REPO_HASH  $FIX/rrs/elsewhere"
  ANS=""
  run_pinned status "$RRREPO"
  assert_exit "$RC" 0 "status of a repo whose record names another path answers"
  assert_contains "$OUT" "record:     ✗ names another spelling, review re-states it: $FIX/rrs/elsewhere" \
    "status reports the stale record as its own row"
  assert_contains "$OUT" "HEAD is approved" "and still judges HEAD against the pin"
  run_pinned list --under "$FIX/rrs"
  assert_exit "$RC" 0 "list survives it"
  assert_contains "$OUT" "record names another path" "list states the stale record"
  run_pinned_split list --format json --under "$FIX/rrs"
  assert_eq "$(jq -r '.pins[0] | [.digest, .record_path, (.problems | join(","))] | join(" ")' "$OUT")" \
    "$RR_REPO_HASH $FIX/rrs/elsewhere record-names-other-path" \
    "the json form keeps the rev and names the stale record as a problem"
  run_pinned show "$RRREPO"
  assert_exit "$RC" 1 "show refuses a record naming another path"
  assert_contains "$OUT" "record names:  " "and says why"
  run_pinned rekey "$RRREPO" "$FIX/rrs/moved"
  assert_exit "$RC" 1 "rekey refuses to move a record naming another path"
  ANS=""
  run_pinned review "$RRREPO"
  assert_exit "$RC" 0 "review of the already-pinned repo succeeds"
  assert_contains "$OUT" "record re-stated, same rev:" "and re-states the record at entry"
  assert_contains "$OUT" "✓ record re-stated, same rev: $FIX/rrs/elsewhere" \
    "naming the path it used to say, last on its row"
  assert_eq "$(next_line "$OUT" "✓ record re-stated, same rev: $FIX/rrs/elsewhere")" \
    "                            → $RRREPO" \
    "the new path continues under it, the arrow hanging so the paths share a column"
  assert_missing "$OUT" "slot renamed:" "the directory name was never stale here"
  assert_contains "$OUT" "already pinned" "and then reports the pin as the no-op it is"
  RR_SLOT="$(slot_of "$RRREPO")"
  assert_eq "$(cat "$RR_SLOT/rev.git")" "$RR_REPO_HASH  $RRREPO" \
    "the record keeps its rev and names this path"
  run_pinned status "$RRREPO"
  assert_missing "$OUT" "names another spelling" "status reports nothing stale afterwards"
  run_pinned list --under "$FIX/rrs"
  assert_missing "$OUT" "record names another path" "nor does list"
else
  fail "record-path git fixture init failed -- run this harness with the sandbox OFF"
fi

# ---------------------------------------------------------------------------
say "S20: the tty drain before every gate"
# ---------------------------------------------------------------------------
# A gate reads one line from /dev/tty, and a line read is a line the terminal
# was ALREADY holding. `less -RF` quits without consuming input when a diff
# fits one screen, so a buffered "\ny\n" used to walk gate -> pager -> approve
# with nothing displayed long enough to read. drain_tty discards the queue
# immediately before each read.
#
# Two halves, because neither alone is the property:
#   * ADJACENCY, over the source: a drain that exists but sits one gate away
#     from the read is not a drain. Counts are pinned by need() above; this
#     pins the pairing.
#   * BEHAVIOR, under a real pty: the stub cannot cover this at all (there
#     is no terminal, and seam 11 says so), and the mechanism is termios, not
#     shell logic -- `stty -icanon min 0 time 0` so read(2) returns 0 bytes on
#     an empty queue. It is driven through script(1) against the function
#     lifted verbatim out of the script, with a control run that must show
#     the un-drained behavior first; if the control does not reproduce it,
#     the pty rig is unusable here and the section says so instead of
#     passing quietly.
DRAIN_GAPS="$(awk '
  /^[ \t]*read -r answer <\/dev\/tty$/ { if (prev !~ /^[ \t]*drain_tty$/) print NR }
  { prev = $0 }' "$SRC")"
assert_eq "$DRAIN_GAPS" "" "every ceremony tty read is preceded by drain_tty"

sed -n '/^drain_tty() {$/,/^}$/p' "$SRC" > "$FIX/drain.bash"
assert_contains "$FIX/drain.bash" "stty -icanon min 0 time 0" \
  "drain_tty is liftable out of the script for the pty run"

cat > "$FIX/ptyprobe" <<PEOF
#!$HARNESS_BASH
# \$1 is the drain under test: drain_tty for the real thing, : for the
# control. The sleep lets the piped input reach the pty before either runs.
set -euo pipefail
. "$FIX/drain.bash"
sleep 1
"\$1"
if read -r -t 2 answer </dev/tty; then
  printf 'ANSWERED:%s\n' "\$answer"
else
  printf 'NOANSWER\n'
fi
PEOF
chmod 755 "$FIX/ptyprobe"

pty_run() { # drain-fn outfile -- feed a queued "junk\ny\n" through a real pty
  local a="$1" o="$2"
  if script --version 2>&1 | grep -qi util-linux; then
    ( printf 'junk\ny\n'; sleep 3 ) \
      | script -q -c "$HARNESS_BASH $FIX/ptyprobe $a" /dev/null >"$o" 2>&1 || true
  else
    ( printf 'junk\ny\n'; sleep 3 ) \
      | script -q /dev/null "$HARNESS_BASH" "$FIX/ptyprobe" "$a" >"$o" 2>&1 || true
  fi
}

if command -v script >/dev/null 2>&1; then
  pty_run : "$FIX/pty-control"
  if grep -q 'ANSWERED:junk' "$FIX/pty-control"; then
    ok "control: without the drain, queued input answers the gate"
    pty_run drain_tty "$FIX/pty-drained"
    assert_contains "$FIX/pty-drained" "NOANSWER" \
      "drain_tty discards input queued before the prompt"
    assert_missing "$FIX/pty-drained" "ANSWERED:" \
      "so nothing queued is read as an answer"
  else
    skip "S20 behavioral half" "script(1) reproduced no un-drained read: no usable pty; the sandbox refuses one, so run this harness sandbox-off before a public release"
  fi
else
  skip "S20 behavioral half" "no script(1)"
fi

# ---------------------------------------------------------------------------
say "S21: content highlighters decorate only (routing, guards, byte fidelity)"
# ---------------------------------------------------------------------------
# Lifted verbatim out of the script, like drain_tty in S20, and driven with
# HL_ON forced: the property is about bytes, not about a terminal. Every
# highlighter must reproduce its input exactly once its SGR codes are
# stripped -- ASCII, UTF-8 and an INVALID multibyte sequence alike -- and put
# color where the suffix says. The guards refuse what awk would not carry
# through unchanged.
# The escape-aware half they share (AWK_UNTRUSTED and the reverse-red
# constants) lifts with them, and so does the scrub highlight_ok runs jq under.
{
  sed -n '/^scrubbed() {/,/^}$/p; /^sjq() {/p' "$SRC"
  sed -n "/^AWK_UNTRUSTED='\$/,/^'\$/p" "$SRC"
  sed -n '/^SGR_RV=/p' "$SRC"
  for fn in highlighter_for highlight_ok highlight_json highlight_bash highlight_md color_diff untrusted_mark; do
    sed -n "/^$fn() {\$/,/^}\$/p" "$SRC"
  done
} > "$FIX/hl.bash"
assert_contains "$FIX/hl.bash" "highlight_md() {" "the highlighters lift out of the script"
hl_run() { # HL_ON-value highlighter-or-shell-snippet infile -> $OUT, $RC
  RC=0
  "$HARNESS_BASH" -c "HL_ON='$1'; . '$FIX/hl.bash'; $2" <"$3" >"$OUT" 2>&1 || RC=$?
}
hl_exact() { # infile label -- the output minus SGR codes is the input, byte for byte
  if LC_ALL=C sed $'s/\033\\[[0-9;]*m//g' "$OUT" | cmp -s - "$1"; then ok "$2"; else fail "$2" "stripped output differs from input"; fi
}
HLD="$FIX/hl"; mkdir -p "$HLD"
printf '#!/usr/bin/env bash\n# a comment\nname="$USER" # trailing\nif [ -n "${name}" ]; then exit 0; fi\nx=$1 # \xe2\x96\xa0\n' > "$HLD/hook.bash"
hl_run 1 highlight_bash "$HLD/hook.bash"
assert_exit "$RC" 0 "highlight_bash exits 0"
hl_exact "$HLD/hook.bash" "bash: stripped output is the input"
assert_contains "$OUT" $'\033[2m#!/usr/bin/env bash' "bash: the shebang is dim"
assert_contains "$OUT" $'\033[2m# a comment' "bash: a comment line is dim"
assert_contains "$OUT" $'\033[2m# trailing' "bash: a trailing comment is dim"
assert_contains "$OUT" $'\033[1;35mif\033[0m' "bash: a keyword is bold magenta"
assert_contains "$OUT" $'\033[1;36m$USER\033[0m' "bash: an expansion inside a string is cyan"
assert_contains "$OUT" $'\033[1;36m${name}\033[0m' "bash: a braced expansion is cyan"
assert_contains "$OUT" $'\033[1;36m$1\033[0m' "bash: a positional is cyan"
assert_contains "$OUT" $' \xe2\x96\xa0' "bash: a UTF-8 glyph passes with no escape inside it"
printf '# Title\n\nProse with 3 digits, 2 commas.\n- a `span` and **bold** here\n| \xe2\x96\xa0 | U+25A0 |\n> quoted\n```\ncode 1\n```\n---\n' > "$HLD/style.md"
hl_run 1 highlight_md "$HLD/style.md"
assert_exit "$RC" 0 "highlight_md exits 0"
hl_exact "$HLD/style.md" "md: stripped output is the input"
assert_contains "$OUT" $'\033[1;36m# Title\033[0m' "md: a heading is cyan"
assert_contains "$OUT" "Prose with 3 digits, 2 commas." "md: prose stays uncolored (no digit or comma coloring)"
assert_contains "$OUT" $'\033[0;32m`span`\033[0m' "md: a code span is green"
assert_contains "$OUT" $'\033[1m**bold**\033[0m' "md: bold is bold"
assert_contains "$OUT" $'\033[2m|\033[0m \xe2\x96\xa0 \033[2m|\033[0m' "md: table pipes are dim, the glyph between them intact"
assert_contains "$OUT" $'\033[2m> \033[0mquoted' "md: a blockquote marker is dim"
assert_contains "$OUT" $'\033[0;32mcode 1\033[0m' "md: a fenced block body is green"
assert_contains "$OUT" $'\033[2m---\033[0m' "md: a rule is dim"
printf 'x \xff\xfe y\n' > "$HLD/bad.md"
hl_run 1 highlight_md "$HLD/bad.md"
assert_exit "$RC" 0 "md: an invalid multibyte sequence does not abort awk"
hl_exact "$HLD/bad.md" "md: an invalid multibyte sequence survives byte-exact"
printf '{"a": 1}\n' > "$HLD/s.json"
hl_run 1 highlight_json "$HLD/s.json"
hl_exact "$HLD/s.json" "json: stripped output is the input"
assert_contains "$OUT" $'\033[1;36m"a"\033[0m' "json: a key is cyan"
# color_diff: one renderer for every reviewed diff. A pair of one removed
# and one added line marks the middle between their common prefix and
# suffix; unequal runs, and pairs sharing only indentation, stay
# line-colored; a boundary never splits a UTF-8 sequence (e9 vs e8 after
# a shared c3 lead byte).
printf '%s\n' 'diff --git a/m.json b/m.json' '--- a/m.json' '+++ b/m.json' \
  '@@ -1,8 +1,7 @@ permissions' ' {' \
  '-    "defaultMode": "auto",' '+    "defaultMode": "plan",' \
  '-  "a": 1,' '-  "b": 2,' '+  "a": 3,' \
  '-    foo' '+    bar' \
  $'-  "x": "\xc3\xa91",' $'+  "x": "\xc3\xa81",' \
  '--- a removed line that looks like a header' '+trailing  ' ' }' > "$HLD/d.diff"
hl_run 1 color_diff "$HLD/d.diff"
assert_exit "$RC" 0 "color_diff exits 0"
hl_exact "$HLD/d.diff" "diff: stripped output is the input"
assert_contains "$OUT" $'\033[1;35mdiff --git a/m.json b/m.json\033[0m' "diff: a file header is bold magenta"
assert_contains "$OUT" $'\033[1;36m@@ -1,8 +1,7 @@ permissions\033[0m' "diff: a hunk header is bold cyan, label included"
assert_contains "$OUT" $'\033[31m-    "defaultMode": "\033[0m\033[31;48;5;52mauto\033[0m\033[31m",\033[0m' \
  "diff: a paired removed line marks only its changed middle"
assert_contains "$OUT" $'\033[32m+    "defaultMode": "\033[0m\033[32;48;5;22mplan\033[0m\033[32m",\033[0m' \
  "diff: a paired added line marks only its changed middle"
assert_contains "$OUT" $'\033[31m-  "a": 1,\033[0m' "diff: two removed lines before one added line stay unmarked"
assert_contains "$OUT" $'\033[32m+  "a": 3,\033[0m' "diff: the added line of an unequal run stays unmarked"
assert_contains "$OUT" $'\033[31m-    foo\033[0m' "diff: a pair sharing only indentation stays unmarked"
assert_contains "$OUT" $'\033[31;48;5;52m\xc3\xa9\033[0m' "diff: a UTF-8 character is marked whole on the removed side"
assert_contains "$OUT" $'\033[32;48;5;22m\xc3\xa8\033[0m' "diff: a UTF-8 character is marked whole on the added side"
assert_contains "$OUT" $'\033[31m--- a removed line that looks like a header\033[0m' \
  "diff: the hunk counts, not the prefix, make a '---' line a removed line"
assert_contains "$OUT" $'\033[32m+trailing\033[0m\033[41m  \033[0m' "diff: an added line's trailing whitespace is marked"
assert_eq "$(grep -cx ' }' "$OUT")" 1 "diff: a context line stays plain"
hl_run "" color_diff "$HLD/d.diff"
hl_exact "$HLD/d.diff" "HL_ON off: color_diff is a byte-identical passthrough"
if LC_ALL=C grep -q $'\033' "$OUT"; then fail "HL_ON off: color_diff adds no escape"; else ok "HL_ON off: color_diff adds no escape"; fi
# Every reviewed diff reaches the pager through color_diff, and git's own
# coloring stays off.
assert_eq "$(grep -c '"\$diff_out" | page' "$SRC")" 0 "no git diff is paged uncolored"
assert_eq "$(grep -c '| color_diff | page' "$SRC")" 0 "no diff reaches the pager without the escaper"
assert_eq "$(grep -cE 'untrusted_page color_diff <"\$(FD_)?DIFF_FILE"' "$SRC")" 5 \
  "every reviewed diff (three review paths, the baseline diff, show) goes through the escaper, then color_diff"
assert_eq "$(grep -c 'untrusted_page color_diff <<<' "$SRC")" 0 \
  "and from a file, never a shell variable, which drops a NUL"
assert_contains "$SRC" '-c color.diff=never diff --no-ext-diff --no-textconv' "sgit_diff renders without git's coloring"

hl_run "" highlight_bash "$HLD/hook.bash"
hl_exact "$HLD/hook.bash" "HL_ON off: highlight_bash is a byte-identical passthrough"
if LC_ALL=C grep -q $'\033' "$OUT"; then fail "HL_ON off: no escape may appear"; else ok "HL_ON off: no escape appears"; fi
hl_run 1 'highlighter_for a.json; echo; highlighter_for b.bash; echo; highlighter_for c.sh; echo; highlighter_for d.md; echo; highlighter_for .claude-lane; echo; highlighter_for e.json.bak; echo' /dev/null
assert_eq "$(cat "$OUT")" $'highlight_json\nhighlight_bash\nhighlight_bash\nhighlight_md' \
  "routing by suffix: json, bash, sh, md"
assert_eq "$(wc -l <"$OUT" | tr -d ' ')" "6" "routing: nothing for .claude-lane or a .bak (two empty answers)"
# The guards. A highlighter reads ESCAPED text now (no NUL, no invalid
# byte, always a final newline), so those are no longer reasons to refuse:
# what is left is a suffix, HL_ON, and for JSON a parse.
hl_run 1 'highlight_ok highlight_bash' "$HLD/hook.bash"
assert_exit "$RC" 0 "guard: a hook may be highlighted"
printf 'a\0b' > "$HLD/nul.bash"
hl_run 1 'highlight_ok highlight_bash' "$HLD/nul.bash"
assert_exit "$RC" 0 "guard: a NUL byte or a missing newline no longer refuses (the escaper has handled them)"
hl_run 1 'highlight_ok ""' "$HLD/hook.bash"
assert_exit "$RC" 1 "guard: no highlighter for the suffix -> escapes only"
hl_run "" 'highlight_ok highlight_bash' "$HLD/hook.bash"
assert_exit "$RC" 1 "guard: HL_ON off -> escapes only"
if command -v jq >/dev/null 2>&1; then
  hl_run 1 'highlight_ok highlight_json' "$HLD/s.json"
  assert_exit "$RC" 0 "guard: valid JSON may be highlighted"
  printf '{"a": \n' > "$HLD/bad.json"
  hl_run 1 'highlight_ok highlight_json' "$HLD/bad.json"
  assert_exit "$RC" 1 "guard: malformed JSON -> escapes only"
fi

# ESCAPES INSIDE COLOR. Every colorizer finds the escape tokens in the text
# it is handed and wears reverse red on each, resuming its own color after
# it; a changed middle never cuts one in half. Fed escaped text here, as
# untrusted_page feeds them.
RV=$'\033[7;31m' RO=$'\033[0m'
printf '%s\n' 'diff --git a/z b/z' '--- a/z' '+++ b/z' '@@ -1,2 +1,2 @@' \
  "-x${BS}u{200B}y" "+x${BS}u{200C}y" " ctx${BS}u{9}end" > "$HLD/esc.diff"
hl_run 1 color_diff "$HLD/esc.diff"
assert_exit "$RC" 0 "color_diff exits 0 over escaped text"
hl_exact "$HLD/esc.diff" "diff: escaped text survives byte for byte"
assert_contains "$OUT" $'\033[31;48;5;52m'"$RV${BS}u{200B}$RO"$'\033[31;48;5;52m' \
  "diff: a changed escape is marked whole, in reverse red, inside the removed middle"
assert_contains "$OUT" $'\033[32;48;5;22m'"$RV${BS}u{200C}$RO"$'\033[32;48;5;22m' \
  "diff: and inside the added middle"
assert_contains "$OUT" "ctx$RV${BS}u{9}${RO}end" "diff: an escape on a context line wears reverse red"
printf '%s\n' "x ${BS}u{A0} y" > "$HLD/esc.txt"
hl_run 1 untrusted_mark "$HLD/esc.txt"
assert_contains "$OUT" "x $RV${BS}u{A0}$RO y" "untrusted_mark: reverse red around the escape and nothing else"
# A backslash-u without the brace is text, not an escape: the escaper lets
# it through as itself, so no colorizer may mark it.
printf '%s\n' "${BS}u00A0 ${BS}U000000A0 ${BS}u{ ${BS}u{} ${BS}u{a0}" > "$HLD/esc-not.txt"
hl_run 1 untrusted_mark "$HLD/esc-not.txt"
assert_missing "$OUT" "$RV" "untrusted_mark: a backslash-u with no brace, or no uppercase hex in one, wears nothing"
hl_run "" untrusted_mark "$HLD/esc.txt"
hl_exact "$HLD/esc.txt" "untrusted_mark with HL_ON off is a passthrough"
printf '{"k\\u00e9y": "v%sv"}\n' "${BS}u{200B}" > "$HLD/esc.json"
hl_run 1 highlight_json "$HLD/esc.json"
assert_contains "$OUT" "$RV${BS}u{200B}$RO"$'\033[0;32m' "json: an escape inside a string resumes the string's green"
printf '#!/bin/sh\necho "a%sb" # c%sd\n' "${BS}u{9}" "${BS}u{200B}" > "$HLD/esc.bash"
hl_run 1 highlight_bash "$HLD/esc.bash"
assert_contains "$OUT" "$RV${BS}u{9}$RO"$'\033[0;32m' "bash: an escape inside a string resumes the string's green"
assert_contains "$OUT" "$RV${BS}u{200B}$RO"$'\033[2m' "bash: an escape inside a comment resumes the dim"
printf '# T%sx\n`a%sb`\n' "${BS}u{200B}" "${BS}u{9}" > "$HLD/esc.md"
hl_run 1 highlight_md "$HLD/esc.md"
assert_contains "$OUT" "$RV${BS}u{200B}$RO"$'\033[1;36m' "md: an escape in a heading resumes the cyan"
assert_contains "$OUT" "$RV${BS}u{9}$RO"$'\033[0;32m' "md: an escape in a code span resumes the green"

# ---------------------------------------------------------------------------
say "S22: shell completions (present, installed, parse, cover every action)"
# ---------------------------------------------------------------------------
# Static files, so the checks are static too. The harness builds nothing, so
# the module's install lines stand in for the build: both files exist, both
# are installed at the shells' vendor paths, each parses under its own shell,
# and each offers exactly the actions usage_text() lists -- a verb added to the
# script without its completion fails here.
COMP="$(dirname "$HERE")/completions"
MOD="$(dirname "$HERE")/nix/module.nix"
USAGE_ACTIONS="$(sed -n '/^usage_text() {$/,/^}$/p' "$SRC" | sed -n '/^usage: /,/^EOF$/p' \
  | sed -n 's/^  \([a-z][a-z]*\) .*/\1/p' | LC_ALL=C sort -u | tr '\n' ' ')"
assert_file "$COMP/pinned.fish" "the fish completion exists"
assert_file "$COMP/_pinned" "the zsh completion exists"
assert_contains "$MOD" '$out/share/fish/vendor_completions.d/pinned.fish' "the module installs the fish completion"
assert_contains "$MOD" '$out/share/zsh/site-functions/_pinned' "the module installs the zsh completion"
if command -v fish >/dev/null 2>&1; then
  RC=0
  fish --no-config -n "$COMP/pinned.fish" >"$OUT" 2>&1 || RC=$?
  assert_exit "$RC" 0 "fish -n parses the fish completion"
  FISH_ACTIONS="$(fish --no-config -c "set fish_complete_path '$COMP' \$__fish_data_dir/completions; complete -C 'pinned '" \
    | cut -f1 | LC_ALL=C sort -u | tr '\n' ' ')" || true   # a fish error fails the assert, not the run
  assert_eq "$FISH_ACTIONS" "$USAGE_ACTIONS" "fish offers exactly the actions usage lists"
else
  skip "S22 fish half" "no fish"
fi
if command -v zsh >/dev/null 2>&1; then
  RC=0
  zsh -n "$COMP/_pinned" >"$OUT" 2>&1 || RC=$?
  assert_exit "$RC" 0 "zsh -n parses the zsh completion"
  RC=0
  zsh -f -c 'fpath=("$1" $fpath); autoload -Uz compinit; compinit -D -u
    [[ $_comps[pinned] == _pinned ]]' zsh "$COMP" >"$OUT" 2>&1 || RC=$?
  assert_exit "$RC" 0 "compinit binds pinned to _pinned"
  ZSH_ACTIONS="$(sed -n "/^      actions=($/,/^      )$/s/^ *'\([a-z][a-z]*\):.*/\1/p" "$COMP/_pinned" \
    | LC_ALL=C sort -u | tr '\n' ' ')"
  assert_eq "$ZSH_ACTIONS" "$USAGE_ACTIONS" "zsh offers exactly the actions usage lists"
else
  skip "S22 zsh half" "no zsh"
fi

# ---------------------------------------------------------------------------
say "S23: approve by words"
# ---------------------------------------------------------------------------
# `review --words`: six words, compared as root against the commit the
# ceremony resolves; a match approves with no diff and no y/N, everything
# else refuses. The pre-sudo half runs with no terminal, names the repo by
# its full path and execs sudo from /. `pinned words` prints the words
# and the command. The plain review shows no words at all.

# The embedded list is BIP39 English, byte for byte.
run_probe eval 'printf "%s\n" "${PINNED_WORDS[@]}"'
assert_eq "$(printf '%s\n' "$POUT" | wc -l | tr -d ' ')" 2048 "the word list holds 2048 words"
assert_eq "$(printf '%s\n' "$POUT" | shasum -a 256 | awk '{print $1}')" \
  2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda \
  "the word list is BIP39 English (its published sha256)"

# The derivation: 11 bits per word from the first hex digit on, six words.
# The first vector was cross-checked against an independent implementation.
run_probe commit_words 383faeb5f6e535432e37131ce8edc1d47aad8952
assert_eq "$POUT" "deal word pulp universe fashion pave" "a known id gives its known words"
run_probe commit_words 0000000000000000000000000000000000000000
assert_eq "$POUT" "abandon abandon abandon abandon abandon abandon" "all-zero bits give the first word"
run_probe commit_words ffffffffffffffffffffffffffffffffffffffff
assert_eq "$POUT" "zoo zoo zoo zoo zoo zoo" "all-one bits give the last word"
run_probe commit_words 383faeb5f6e535432e37131ce8edc1d47aad8952383faeb5f6e535432e37131c
assert_eq "$POUT" "deal word pulp universe fashion pave" "a SHA-256 id uses the same leading bits"
run_probe commit_words 383faeb
assert_exit "$RC" 1 "a short id gets no words"
run_probe commit_words 383FAEB5F6E535432E37131CE8EDC1D47AAD8952
assert_exit "$RC" 1 "an id that is not lowercase hex gets no words"

# The argument's shape: six list words, single hyphens, lowercase.
run_probe valid_words_arg deal-word-pulp-universe-fashion-pave
assert_exit "$RC" 0 "six list words joined by hyphens are well formed"
for bad in deal-word-pulp-universe-fashion deal-word-pulp-universe-fashion-pave-zoo \
  deal-word-pulp-universe-fashion-xyzzy Deal-word-pulp-universe-fashion-pave \
  deal--word-pulp-universe-fashion-pave -deal-word-pulp-universe-fashion-pave \
  deal-word-pulp-universe-fashion-pave- "deal word pulp universe fashion pave" ""; do
  run_probe valid_words_arg "$bad"
  assert_exit "$RC" 1 "malformed --words refused: '$bad'"
done

if [ "$GIT_OK" -eq 1 ]; then
  REPO_W="$FIX/wordsfix"
  mkdir -p "$REPO_W"
  bgit "$REPO_W" init -q
  printf 'w0\n' > "$REPO_W/w.txt"
  bgit "$REPO_W" add w.txt; bgit "$REPO_W" commit -q -m "w0 base"
  W_BASE="$(bgit "$REPO_W" rev-parse 'HEAD^{commit}')"
  printf 'w1\n' > "$REPO_W/w.txt"
  bgit "$REPO_W" commit -q -am "w1 next"
  W_C1="$(bgit "$REPO_W" rev-parse 'HEAD^{commit}')"
  W_SLOT="$(slot_of "$REPO_W")"
  W_REAL="$(ondisk_path "$REPO_W")"
  read -r W1 W2 W3 W4 W5 W6 <<<"$("$PROBE" commit_words "$W_C1")"
  W_ARG="$W1-$W2-$W3-$W4-$W5-$W6"
  if [ "$W4" = abandon ]; then WRONG=zoo; else WRONG=abandon; fi

  # --- the root side --------------------------------------------------------
  # A match approves: no diff, no y/N (end of input stands for "no terminal").
  seed_rev "$REPO_W" "$W_BASE"
  ANS=""
  run_pinned review "$REPO_W" --words "$W_ARG" --commits 1
  assert_exit "$RC" 0 "the right six words approve"
  assert_eq "$(rev_in "$W_SLOT/rev.git")" "$W_C1" "the pin moved to the commit the words name"
  assert_contains "$OUT" "words:      $W1 $W2 $W3  $W4 $W5 $W6" "the matched words are shown in two groups of three"
  assert_eq "$(lines_before "$OUT" "words:" 2)" "repo:       $REPO_W|candidate:  $W_C1|" \
    "the rows a y/N would have stood under print as the record of the answer"
  assert_before "$OUT" "--- commits since last approval ---" "words:" "...after the commits they cover"
  assert_missing "$OUT" "--- diff " "no diff"
  assert_missing "$OUT" "[y/N]" "no y/N: the authentication was the answer"
  assert_missing "$OUT" "Enter open" "no review gate"
  assert_contains "$OUT" "✓ approved: ${W_C1:0:10} in $REPO_W" \
    "the approval names the short hash, then the repo"
  assert_missing "$OUT" "/rev.git" "and not the slot's storage path"
  assert_contains "$OUT" "commits:    1 since the pin" "the count is shown beside the words"

  # --commits: the size of the range, required with --words and only with
  # it, compared against the range the ceremony lists.
  seed_rev "$REPO_W" "$W_BASE"
  run_pinned review "$REPO_W" --words "$W_ARG" --commits 2
  assert_exit "$RC" 1 "a count other than the range refuses"
  assert_eq "$(rev_in "$W_SLOT/rev.git")" "$W_BASE" "...and leaves the pin"
  assert_contains "$OUT" "the range since the pin holds 1 commit, not the 2 --commits states; pin unchanged" \
    "...and states both numbers"
  assert_missing "$OUT" "words:" "...and prints no rows: a refusal is no record"
  run_pinned review "$REPO_W" --words "$W_ARG"
  assert_exit "$RC" 1 "--words without --commits refuses"
  assert_contains "$OUT" "--words needs --commits N" "...and names the missing count"
  run_pinned review "$REPO_W" --commits 1
  assert_exit "$RC" 1 "--commits without --words refuses"
  assert_contains "$OUT" "--commits goes with --words" "...and says what it belongs to"
  for bad in 0 01 -1 x 1x ""; do
    run_pinned review "$REPO_W" --words "$W_ARG" --commits "$bad"
    assert_exit "$RC" 1 "malformed --commits refused: '$bad'"
  done
  run_pinned review "$REPO_W" --words "$W_ARG" --commits 1 --commits 1
  assert_exit "$RC" 1 "--commits twice refuses"
  assert_eq "$(rev_in "$W_SLOT/rev.git")" "$W_BASE" "no --commits refusal moved the pin"

  # One word off, two swapped: refused, the pin unchanged, the right words
  # never printed.
  seed_rev "$REPO_W" "$W_BASE"
  run_pinned review "$REPO_W" --words "$W1-$W2-$W3-$WRONG-$W5-$W6" --commits 1
  assert_exit "$RC" 1 "one wrong word refuses"
  assert_eq "$(rev_in "$W_SLOT/rev.git")" "$W_BASE" "a refusal leaves the pin"
  assert_contains "$OUT" "the words do not match $W_C1; pin unchanged" "the refusal names the commit"
  assert_contains "$OUT" "review it the usual way: pinned review " "...and the way forward"
  assert_missing "$OUT" "words:" "the right words are never shown on a mismatch"
  if [ "$W1" != "$W2" ]; then
    run_pinned review "$REPO_W" --words "$W2-$W1-$W3-$W4-$W5-$W6" --commits 1
    assert_exit "$RC" 1 "the right words in the wrong order refuse"
  fi

  # A planted commit on top: the words name the commit underneath, so the
  # review of HEAD refuses them.
  printf 'w2\n' > "$REPO_W/w.txt"
  bgit "$REPO_W" commit -q -am "w2 planted"
  seed_rev "$REPO_W" "$W_BASE"
  run_pinned review "$REPO_W" --words "$W_ARG" --commits 1
  assert_exit "$RC" 1 "words for the commit under a planted one refuse"
  assert_eq "$(rev_in "$W_SLOT/rev.git")" "$W_BASE" "...and leave the pin"
  bgit "$REPO_W" reset -q --hard "$W_C1"

  # Shape and combinations, refused before anything is read.
  run_pinned review "$REPO_W" --words "$W1-$W2-$W3-$W4-$W5" --commits 1
  assert_exit "$RC" 1 "five words refuse"
  run_pinned review "$REPO_W" --words "$W_ARG" --words "$W_ARG" --commits 1
  assert_exit "$RC" 1 "--words twice refuses"
  run_pinned review "$REPO_W" --words "$W_ARG" --step --commits 1
  assert_exit "$RC" 1 "--words with --step refuses"
  run_pinned review "$REPO_W" --words "$W_ARG" --backward --commits 1
  assert_exit "$RC" 1 "--words with an ancestry declaration refuses"
  run_pinned review "$REPO_W" "$REPO_W" --words "$W_ARG" --commits 1
  assert_exit "$RC" 1 "--words binds to one repo"
  assert_contains "$OUT" "bind to one repo" "...and says so"
  run_pinned review --file "$REPO_W/w.txt" --words "$W_ARG" --commits 1
  assert_exit "$RC" 1 "--words does not combine with --file"
  assert_eq "$(rev_in "$W_SLOT/rev.git")" "$W_BASE" "no refusal moved the pin"

  # A backward move: the floor refuses it undeclared, as for any review.
  seed_rev "$REPO_W" "$W_C1"
  bgit "$REPO_W" reset -q --hard "$W_BASE"
  read -r B1 B2 B3 B4 B5 B6 <<<"$("$PROBE" commit_words "$W_BASE")"
  run_pinned review "$REPO_W" --words "$B1-$B2-$B3-$B4-$B5-$B6" --commits 1
  assert_exit "$RC" 1 "a backward move is never approved by words"
  assert_eq "$(rev_in "$W_SLOT/rev.git")" "$W_C1" "...the pin stays"
  bgit "$REPO_W" reset -q --hard "$W_C1"

  # A first approval reads the full tree.
  mv "$W_SLOT" "$FIX/wordsfix-slot.aside"
  run_pinned review "$REPO_W" --words "$W_ARG" --commits 1
  assert_exit "$RC" 1 "a first approval is never approved by words"
  assert_contains "$OUT" "a first approval reads the full tree" "...and says why"
  assert_absent "$W_SLOT/rev.git" "...and writes no record"

  # --tag: the words name the tag's commit, wherever HEAD is, and the
  # release name is declared as with any --tag review.
  seed_rev "$REPO_W" "$W_BASE"
  bgit "$REPO_W" tag w-v1 "$W_C1"
  printf 'w3\n' > "$REPO_W/w.txt"
  bgit "$REPO_W" commit -q -am "w3 after the tag"
  run_pinned review "$REPO_W" --tag w-v1 --words "$W_ARG" --commits 1
  assert_exit "$RC" 0 "the tag's commit is approved by its words"
  assert_eq "$(rev_in "$W_SLOT/rev.git")" "$W_C1" "the pin is the tag's commit, not HEAD"
  assert_contains "$OUT" "✓ declared:" "the release name is declared"
  bgit "$REPO_W" reset -q --hard "$W_C1"

  # The plain review is the plain review: no words, two answers.
  seed_rev "$REPO_W" "$W_BASE"
  ANS="
y
"
  run_pinned review "$REPO_W"
  assert_exit "$RC" 0 "a plain review still approves by reading"
  assert_missing "$OUT" "words:" "a plain review shows no words"
  assert_missing "$OUT" "missing word" "...and offers no word"
  assert_contains "$OUT" "--- diff " "...and shows the diff"
  seed_rev "$REPO_W" "$W_BASE"
  ANS="$W4
n
"
  run_pinned review "$REPO_W"
  assert_exit "$RC" 2 "a word typed at the plain gate is not an answer"
  assert_contains "$OUT" "not an answer" "...and is named as one"

  # --- before sudo ----------------------------------------------------------
  # No terminal, no gate: the exec is reached, from /, and the
  # repo named by its full path even when given relative.
  seed_rev "$REPO_W" "$W_BASE"
  NOTTY=1
  ANS=""
  cd "$FIX"
  run_preview review wordsfix --words "$W_ARG" --commits 1
  cd - >/dev/null
  assert_exit "$RC" 98 "--words reaches its own exec with no terminal"
  assert_contains "$OUT" "words-exec:/" "the exec runs from /"
  assert_contains "$OUT" "$W_REAL" "the argv names the repo by its full path"
  assert_missing "$OUT" "words-exec:wordsfix" "...never the relative spelling"
  assert_missing "$OUT" "no tty for confirmation" "no terminal is not an error here"
  assert_missing "$OUT" "Enter run" "no pre-sudo gate"
  assert_contains "$OUT" "and approves on a match" "the contract line says the words are the answer"
  assert_missing "$OUT" "dialog" "and never names a sudo dialog as the consent"
  assert_shows_cmd "$OUT" "sudo -- $PREVIEW review $W_REAL --words $W_ARG --commits 1" \
    "the printed command is the one sudo runs"
  # Without --words nothing changed: off-tty still refuses.
  run_preview review "$REPO_W"
  assert_exit "$RC" 2 "a plain review off-tty still refuses"
  # Refusals cost no authentication.
  run_preview review "$REPO_W" --words "$W1-$W2" --commits 1
  assert_exit "$RC" 1 "malformed words refuse before sudo"
  run_preview review "$REPO_W" --words "$W_ARG" --trust --commits 1
  assert_exit "$RC" 1 "--words with --trust refuses before sudo"
  run_preview review "$REPO_W" --words
  assert_exit "$RC" 1 "--words with no value refuses before sudo"
  run_preview review "$REPO_W" --words "$W_ARG" --commits 2
  assert_exit "$RC" 1 "a wrong count refuses before sudo"
  assert_contains "$OUT" "holds 1 commit, not the 2 --commits states" "...in the root side's words"
  run_preview review "$REPO_W" --words "$W_ARG"
  assert_exit "$RC" 1 "--words without --commits refuses before sudo"
  run_preview review "$REPO_W" --commits 1
  assert_exit "$RC" 1 "--commits without --words refuses before sudo"
  run_preview review "$REPO_W" --words "$W_ARG" --commits 0
  assert_exit "$RC" 1 "a zero count refuses before sudo"
  run_preview review "$REPO_W" --words "$W_ARG" --commits
  assert_exit "$RC" 1 "--commits with no value refuses before sudo"
  mv "$W_SLOT" "$FIX/wordsfix-slot.aside2"
  run_preview review "$REPO_W" --words "$W_ARG" --commits 1
  assert_exit "$RC" 1 "a first approval refuses --words before sudo"
  NOTTY=""

  # --- pinned words ---------------------------------------------------------
  seed_rev "$REPO_W" "$W_BASE"
  ANS=""
  run_pinned words "$REPO_W" "${W_C1:0:7}"
  assert_exit "$RC" 0 "words on a forward commit exits 0"
  assert_contains "$OUT" "commit:     $W_C1" "a short rev is shown as the full id"
  assert_contains "$OUT" "words:      $W1 $W2 $W3  $W4 $W5 $W6" "the six words, two groups of three"
  assert_contains "$OUT" "approve:    pinned review $W_REAL --words $W_ARG --commits 1" "the command that approves it"
  assert_contains "$OUT" "--- commits since last approval ---" "the listing since the pin"
  assert_missing "$OUT" "git HEAD:" "no HEAD row while HEAD is this commit"

  run_pinned words "$REPO_W" w-v1
  assert_contains "$OUT" "approve:    pinned review $W_REAL --tag w-v1 --words $W_ARG --commits 1" \
    "a release tag gets --tag in the command"

  printf 'w2\n' > "$REPO_W/w.txt"
  bgit "$REPO_W" commit -q -am "w2 planted"
  run_pinned words "$REPO_W" "$W_C1"
  assert_contains "$OUT" "not this commit; a review of HEAD would refuse these words" \
    "a commit on top shows as a different HEAD"
  assert_missing "$OUT" "approve:" "...and no command is offered"
  run_pinned words "$REPO_W" w-v1
  assert_missing "$OUT" "git HEAD:" "a tag is reviewed by --tag, so HEAD is not a warning"
  assert_contains "$OUT" "--tag w-v1 --words $W_ARG --commits 1" "...and its command stands"
  bgit "$REPO_W" reset -q --hard "$W_C1"

  seed_rev "$REPO_W" "$W_C1"
  run_pinned words "$REPO_W" "$W_C1"
  assert_contains "$OUT" "(none: already pinned)" "an already-pinned commit has no words"
  run_pinned words "$REPO_W" "$W_BASE"
  assert_contains "$OUT" "(none: a backward move is read" "a backward move has no words"
  mv "$W_SLOT" "$FIX/wordsfix-slot.aside3"
  run_pinned words "$REPO_W" "$W_C1"
  assert_contains "$OUT" "(none: a first approval reads the full tree)" "a first approval has no words"
  run_pinned words "$REPO_W"
  assert_exit "$RC" 1 "words needs the rev; it never defaults to HEAD"
  run_pinned words "$REPO_W" no-such-rev
  assert_exit "$RC" 1 "an unknown rev is refused"
fi

# ---------------------------------------------------------------------------
say "S24: signer --key --yes"
# ---------------------------------------------------------------------------
# --yes answers signer's y/N only when the key is on the command line. The
# user tier's allowed_signers is saved and put back, so later readers of
# the fixture see what they saw before.
if command -v ssh-keygen >/dev/null 2>&1; then
  SK_FILE="$PINNED_ROOT/$USERNAME/policy/allowed_signers"
  SK_SAVED=""
  [ -f "$SK_FILE" ] && cp -p "$SK_FILE" "$FIX/allowed_signers.saved" && SK_SAVED=1
  ssh-keygen -q -t ed25519 -N '' -C yes-test -f "$FIX/yes-key" </dev/null
  SK_LINE="$(cat "$FIX/yes-key.pub")"
  ANS=""
  run_pinned signer add --key "$SK_LINE" --principal yes@test --yes
  assert_exit "$RC" 0 "signer add --key --yes records with no answer"
  assert_missing "$OUT" "[y/N]" "and asks nothing"
  assert_contains "$OUT" "fingerprint:  " "the fingerprint is still shown, two spaces past the widest label"
  assert_contains "$OUT" "✓ added:" "the result is confirmed as always"
  ANS=""
  run_pinned signer remove --key "$SK_LINE" --yes
  assert_exit "$RC" 0 "signer remove --key --yes removes with no answer"
  assert_missing "$OUT" "[y/N]" "and asks nothing"
  # The signers file's lines are someone else's text: a full line names its
  # own principal, unchecked, so a hidden character in it shows as an escape
  # on the key: row, in the listing and on the entries: row, never raw.
  ZW="$(printf '\342\200\213')"
  SK_BLOB="$(awk '{ print $2 }' "$FIX/yes-key.pub")"
  ANS=""
  run_pinned signer add --key "hid${ZW}den@test ssh-ed25519 $SK_BLOB" --yes
  assert_exit "$RC" 0 "a full line with a hidden character in its principal records"
  assert_contains "$OUT" "key:          hid${BS}u{200B}den@test ssh-ed25519 $SK_BLOB" \
    "the key: row shows the hidden character as an escape"
  assert_missing "$OUT" "$ZW" "and nothing raw"
  run_pinned signer list
  assert_contains "$OUT" "hid${BS}u{200B}den@test" "the listing escapes the principal"
  assert_missing "$OUT" "$ZW" "and shows nothing raw"
  run_pinned signer remove --key "$SK_LINE" --yes
  assert_exit "$RC" 0 "signer remove takes that entry out"
  assert_contains "$OUT" "entries:      hid${BS}u{200B}den@test ssh-ed25519 $SK_BLOB" \
    "the entries: row shows the file's line escaped"
  assert_missing "$OUT" "$ZW" "and nothing raw"
  if [ -n "$SK_SAVED" ]; then
    cp -p "$FIX/allowed_signers.saved" "$SK_FILE"
  else
    mv "$SK_FILE" "$FIX/allowed_signers.after-s24"
  fi
else
  skip "S24" "no ssh-keygen"
fi

# ---------------------------------------------------------------------------
say "S25: third-party text is shown escaped (the shared escaper)"
# ---------------------------------------------------------------------------
# One escaper, untrusted_escape, renders every byte of text pinned did not
# write: a hidden code point as \u{HEX} (uppercase, no leading zeros), an
# invalid byte as \xHH, a literal backslash before u{ or before x and a hex
# digit as the escape of the backslash, and everything else as itself.
# Driven through the PROBE, bytes in, bytes out; the expected forms are
# spelled here, not computed by the code under test.
U8() { perl -CO -e 'print chr(hex($ARGV[0]))' "$1"; }   # one code point, UTF-8
esc_want() { # hex -> the escape pinned must print for it
  printf '%su{%X}' "$BS" "$((16#$1))"
}
# Each range of the hidden list: its first, a middle and its last code
# point, one per line between markers. LF is the line break itself, so
# U+000A is the one member of U+0000-001F not on a line of its own.
ESC_RANGES="0000:001F 007F:009F 00A0:00A0 00AD:00AD 034F:034F 061C:061C 115F:1160
  17B4:17B5 180B:180E 2000:200F 2028:202F 205F:206F 3000:3000 3164:3164 FE00:FE0F
  FEFF:FEFF FFA0:FFA0 FFF9:FFFB E0000:E007F E0100:E01EF"
# And each range's neighbors just outside it, which must print as themselves.
ESC_PLAIN="0020 007E 00A1 00AC 00AE 034E 0350 061B 061D 115E 1161 17B3 17B6 180A
  180F 1FFF 2010 2027 2030 205E 2070 2FFF 3001 3163 3165 FDFF FE10 FEFE FF00 FF9F
  FFA1 FFF8 FFFC DFFFF E0080 E00FF E01F0"
: >"$FIX/esc-in"; : >"$FIX/esc-want"
for r in $ESC_RANGES; do
  lo="${r%:*}" hi="${r#*:}"
  mid="$(printf '%04X' $(( (16#$lo + 16#$hi) / 2 )))"
  for cp in "$lo" "$mid" "$hi"; do
    [ "$cp" != 000A ] || continue
    { printf '%s <' "$r"; U8 "$cp"; printf '>\n'; } >>"$FIX/esc-in"
    printf '%s <%s>\n' "$r" "$(esc_want "$cp")" >>"$FIX/esc-want"
  done
done
for cp in $ESC_PLAIN; do
  { printf 'plain %s <' "$cp"; U8 "$cp"; printf '>\n'; } | tee -a "$FIX/esc-want" >>"$FIX/esc-in"
done
RC=0
"$PROBE" untrusted_escape <"$FIX/esc-in" >"$OUT" 2>"$ERRF" || RC=$?
assert_exit "$RC" 0 "the escaper exits 0 over every hidden range"
for r in $ESC_RANGES; do
  if [ "$(grep -F -e "$r <" "$OUT")" = "$(grep -F -e "$r <" "$FIX/esc-want")" ]; then
    ok "hidden range U+${r/:/-U+}: first, middle and last code point escaped"
  else
    fail "hidden range U+${r/:/-U+}: first, middle and last code point escaped" \
      "got:  $(grep -F -e "$r <" "$OUT" | tr '\n' ' ')" "want: $(grep -F -e "$r <" "$FIX/esc-want" | tr '\n' ' ')"
  fi
done
if [ "$(grep '^plain ' "$OUT")" = "$(grep '^plain ' "$FIX/esc-want")" ]; then
  ok "every neighbor just outside a hidden range prints as itself"
else
  fail "every neighbor just outside a hidden range prints as itself" \
    "$(diff <(grep '^plain ' "$FIX/esc-want") <(grep '^plain ' "$OUT") || true)"
fi
assert_eq "$(wc -l <"$OUT" | tr -d ' ')" "$(wc -l <"$FIX/esc-want" | tr -d ' ')" \
  "one output line per input line: no escape invents or drops a line"

# Tab and CR escape; a plain space does not; LF stays the line break.
RC=0
ESC_OUT="$(printf 'a\tb\rc d\ne f' | "$PROBE" untrusted_escape)" || RC=$?
assert_exit "$RC" 0 "the escaper exits 0 over tab, CR and LF"
assert_eq "$ESC_OUT" "a${BS}u{9}b${BS}u{D}c d"$'\n'"e f" \
  "tab and CR escape, a plain space stays, LF is the line break"

# THE SELF-ESCAPE: a literal backslash that would read as the start of an
# escape -- followed by u{ (whatever follows the brace), or by x and a hex
# digit of either case -- shows as the escape of the backslash, so an escape
# on screen can only be one. A backslash before anything else prints as
# itself.
E5C="${BS}u{5C}"
ESC_OUT="$(printf '%s' "${BS}u{41} ${BS}u{zz ${BS}u{ ${BS}x41 ${BS}xa ${BS}xg ${BS}x ${BS}${BS} ${BS}n end" \
  | "$PROBE" untrusted_escape)"
assert_eq "$ESC_OUT" "${E5C}u{41} ${E5C}u{zz ${E5C}u{ ${E5C}x41 ${E5C}xa ${BS}xg ${BS}x ${BS}${BS} ${BS}n end" \
  "a literal backslash before u{, or before x and a hex digit, is itself escaped, any other backslash is not"
# No escape is spelled without the brace, so a backslash before u and no
# brace, or before a plain U, cannot read as one and prints as itself.
ESC_OUT="$(printf '%s' "${BS}u0041 ${BS}ua ${BS}u ${BS}U0001F600 ${BS}U end" | "$PROBE" untrusted_escape)"
assert_eq "$ESC_OUT" "${BS}u0041 ${BS}ua ${BS}u ${BS}U0001F600 ${BS}U end" \
  "a literal backslash before u with no brace, or before a plain U, prints as itself"

# A byte that is not part of valid UTF-8 shows as \xHH, one per byte: a lone
# continuation byte, a truncated sequence, an overlong form, a surrogate, a
# code point past U+10FFFF, and 0xFF.
ESC_OUT="$(printf '<\x80> <\xc3(> <\xc0\xaf> <\xed\xa0\x80> <\xf4\x90\x80\x80> <\xff>' \
  | "$PROBE" untrusted_escape)"
assert_eq "$ESC_OUT" "<${BS}x80> <${BS}xC3(> <${BS}xC0${BS}xAF> <${BS}xED${BS}xA0${BS}x80> <${BS}xF4${BS}x90${BS}x80${BS}x80> <${BS}xFF>" \
  "each invalid byte shows as its own \\xHH escape"
# Valid text outside the list is untouched, NUL included in the list.
ESC_OUT="$(printf 'caf\303\251 \342\234\223 \346\227\245 \000.' | "$PROBE" untrusted_escape)"
assert_eq "$ESC_OUT" "$(printf 'caf\303\251 \342\234\223 \346\227\245 ')${BS}u{0}." \
  "valid UTF-8 off the list prints as itself, and NUL shows escaped"

# Color: with the stream's reverse red on, each escape wears it and the
# row's own color resumes after it; with it off (NO_COLOR, or no tty), the
# escape text alone. untrusted_var is the one-value form every row uses.
ESC_ZW="$(printf "a\342\200\213b")"
export ESC_ZW
run_probe eval 'C_RV="$SGR_RV" C_DIM="<dim>"; untrusted_var v "$ESC_ZW" "$C_DIM"; printf "%s" "$v"'
assert_eq "$POUT" "a"$'\033[7;31m'"${BS}u{200B}"$'\033[0m'"<dim>b" \
  "color on: reverse red around the escape, then the row's color again"
run_probe eval 'untrusted_var v "$ESC_ZW" "<dim>"; printf "%s" "$v"'
assert_eq "$POUT" "a${BS}u{200B}b" "color off: the escape text alone, no SGR at all"
run_probe eval 'untrusted_var v "plain subject (no escapes)"; printf "%s" "$v"'
assert_eq "$POUT" "plain subject (no escapes)" "printable ASCII is its own escaped form"
assert_eq "$(grep -c '7;31m' "$SRC")" 1 "reverse red is defined once and worn by nothing else"

# TWO KINDS OF ESCAPE: only the escape of a hidden-list character wears the
# reserved style. A kept escape -- an invalid byte, the self-escaped
# backslash -- shows as exactly what it is, in the row's own color.
ESC_KEPT="a$(printf '\377') ${BS}u{41} $(printf '\342\200\213')d"
export ESC_KEPT
run_probe eval 'C_RV="$SGR_RV"; untrusted_var v "$ESC_KEPT" "<c>"; printf "%s" "$v"'
assert_eq "$POUT" "a${BS}xFF ${BS}u{5C}u{41} "$'\033[7;31m'"${BS}u{200B}"$'\033[0m'"<c>d" \
  "a kept escape takes no style, a hidden one wears reverse red"
ESC_MARKED="${BS}xFF ${BS}u{5C}u{1} ${BS}u{200B}"
export ESC_MARKED
run_probe eval 'HL_ON=1; printf "%s\n" "$ESC_MARKED" | untrusted_mark'
assert_eq "$POUT" "${BS}xFF ${BS}u{5C}u{1} "$'\033[7;31m'"${BS}u{200B}"$'\033[0m' \
  "the colorizers style hidden escapes only"
# Decode first: only the bytes that fail are escaped.
ESC_OUT="$(printf '\303\251\377' | "$PROBE" untrusted_escape)"
assert_eq "$ESC_OUT" "$(printf '\303\251')${BS}xFF" "C3 A9 FF shows as e-acute, then \\xFF"

# LAYOUT. A document read as lines (doc mode) shows a tab as itself; when
# every LF has a CR before it, the pairs draw as plain breaks and the mode's
# first byte says C; any other CR is escaped where it is.
TAB=$'\t' CR=$'\r'
ESC_OUT="$(printf 'a\tb\r\nc\r\n' | "$PROBE" untrusted_pl doc; printf x)"
assert_eq "${ESC_OUT%x}" "Ca${TAB}b"$'\n'"c"$'\n' "doc: a tab is layout, CRLF pairs are breaks, and the mode says CRLF"
ESC_OUT="$(printf 'a\r\nb\n' | "$PROBE" untrusted_pl doc; printf x)"
assert_eq "${ESC_OUT%x}" "-a${BS}u{D}"$'\n'"b"$'\n' "doc: mixed endings escape every CR and claim nothing"
ESC_OUT="$(printf 'a\r\nb\r\r\nc\r' | "$PROBE" untrusted_pl doc; printf x)"
assert_eq "${ESC_OUT%x}" "Ca"$'\n'"b${BS}u{D}"$'\n'"c${BS}u{D}" \
  "doc: a CR not directly before an LF stays escaped, in a CRLF file too"
ESC_OUT="$(printf 'a\tb\r\n' | "$PROBE" untrusted_escape)"
assert_eq "$ESC_OUT" "a${BS}u{9}b${BS}u{D}" "field: a tab and a CR stay escaped"

# A diff: the rule holds per file, over content lines with a real LF; a
# CRLF file gets one header line before its first hunk. Header lines are
# single-line fields, so their tabs stay escaped.
cat >"$FIX/crlf.diff" <<EOF
diff --git a/c.txt b/c.txt
--- a/c.txt
+++ b/c.txt
@@ -1,2 +1,2 @@ ctx${TAB}x
 one${CR}
-two${CR}
+t${TAB}wo${CR}
diff --git a/m.txt b/m.txt
--- a/m.txt
+++ b/m.txt
@@ -1,2 +1,2 @@
 p${CR}
-q
+Q
diff --git a/n.txt b/n.txt
--- a/n.txt
+++ b/n.txt
@@ -1,2 +1,2 @@
 a${CR}
-b${CR}
\\ No newline at end of file
+B${CR}
\\ No newline at end of file
EOF
cat >"$FIX/crlf.want" <<EOF
diff --git a/c.txt b/c.txt
--- a/c.txt
+++ b/c.txt
CRLF line endings
@@ -1,2 +1,2 @@ ctx${BS}u{9}x
 one
-two
+t${TAB}wo
diff --git a/m.txt b/m.txt
--- a/m.txt
+++ b/m.txt
@@ -1,2 +1,2 @@
 p${BS}u{D}
-q
+Q
diff --git a/n.txt b/n.txt
--- a/n.txt
+++ b/n.txt
CRLF line endings
@@ -1,2 +1,2 @@
 a
-b${BS}u{D}
\\ No newline at end of file
+B${BS}u{D}
\\ No newline at end of file
EOF
RC=0
"$PROBE" untrusted_pl diff <"$FIX/crlf.diff" >"$OUT" 2>"$ERRF" || RC=$?
assert_exit "$RC" 0 "the escaper exits 0 in diff mode"
if cmp -s "$OUT" "$FIX/crlf.want"; then
  ok "diff: CRLF per file, mixed endings escaped, a CR before a missing newline escaped, content tabs are layout"
else
  fail "diff: CRLF per file, mixed endings escaped, a CR before a missing newline escaped, content tabs are layout" \
    "$(diff "$FIX/crlf.want" "$OUT" || true)"
fi

if [ "$GIT_OK" -eq 1 ]; then
  # End to end: a hidden character in a subject and in the diff reaches the
  # ceremony display only as its escape.
  REPO_E="$FIX/escfix"
  mkdir -p "$REPO_E"
  bgit "$REPO_E" init -q
  printf 'e0\n' > "$REPO_E/e.txt"
  bgit "$REPO_E" add e.txt; bgit "$REPO_E" commit -q -m "e0 base"
  E_BASE="$(bgit "$REPO_E" rev-parse 'HEAD^{commit}')"
  printf 'e1\342\200\256rtl\n' > "$REPO_E/e.txt"
  bgit "$REPO_E" commit -q -am "$(printf 'e1 hidden\342\200\213mark')"
  seed_rev "$REPO_E" "$E_BASE"
  ANS='
y
'
  run_pinned review "$REPO_E"
  assert_exit "$RC" 0 "review over hidden characters exits 0"
  assert_contains "$OUT" "e1 hidden${BS}u{200B}mark" "the subject shows its zero-width space as an escape"
  assert_contains "$OUT" "+e1${BS}u{202E}rtl" "the diff shows its bidi override as an escape"
  if LC_ALL=C grep -q -e $'\342\200\213' -e $'\342\200\256' "$OUT"; then
    fail "no hidden character reaches the display raw"
  else
    ok "no hidden character reaches the display raw"
  fi

  # The diff body is a document: a tab shows as itself, and a file whose
  # every line ends CR LF says so once, in its own header block.
  printf 'one\r\ntwo\r\n' > "$REPO_E/w.bat"
  printf 'x\ty\n' > "$REPO_E/t.txt"
  bgit "$REPO_E" add w.bat t.txt; bgit "$REPO_E" commit -q -m "e2 crlf and tab"
  ANS='
y
'
  run_pinned review "$REPO_E"
  assert_exit "$RC" 0 "review over a CRLF file and a tab exits 0"
  assert_eq "$(awk '/^\+\+\+ b\/w\.bat$/ { getline; print; exit }' "$OUT")" "CRLF line endings" \
    "the CRLF file's header block states its line endings"
  assert_eq "$(grep -cxF -e '+one' "$OUT")" 1 "and its lines draw as plain breaks"
  assert_missing "$OUT" "${BS}u{D}" "no CR escape where every line ends CR LF"
  assert_contains "$OUT" "+x${TAB}y" "a tab in the diff body shows as itself"
  if LC_ALL=C grep -q "$CR" "$OUT"; then fail "no raw CR reaches the display"; else ok "no raw CR reaches the display"; fi

  # The file view states it on the section rule over the text.
  printf 'a\r\nb\r\n' > "$FIX/show-crlf.bat"
  ANS=""
  run_pinned show "$FIX/show-crlf.bat"
  assert_exit "$RC" 0 "show of a CRLF file exits 0"
  assert_contains "$OUT" "--- exactly the bytes being hashed (CRLF line endings) ---" \
    "the section rule states the line endings"
  assert_missing "$OUT" "${BS}u{D}" "and the lines draw as plain breaks"
  printf 'a\r\nb\n' > "$FIX/show-mixed.txt"
  run_pinned show "$FIX/show-mixed.txt"
  assert_contains "$OUT" "--- exactly the bytes being hashed ---" "mixed endings claim nothing on the rule"
  assert_contains "$OUT" "a${BS}u{D}" "and the lone CR shows escaped"

  # FAIL CLOSED: an escaper that fails stops the ceremony. Nothing is shown
  # raw in its place and nothing is recorded.
  sed 's/^  scrubbed perl -e "\$UNTRUSTED_PL" -- "\$@"$/  return 3/' \
    "$STUB" > "$FIX/pinned-noesc"
  chmod 755 "$FIX/pinned-noesc"
  assert_eq "$(grep -c '^  return 3$' "$FIX/pinned-noesc")" 1 "the failing-escaper stub took its seam"
  seed_rev "$REPO_E" "$E_BASE"
  printf '\ny\n' > "$FIX/stdin"
  RC=0
  "$FIX/pinned-noesc" review "$REPO_E" <"$FIX/stdin" >"$OUT" 2>&1 || RC=$?
  assert_exit "$RC" 1 "a failing escaper stops the review"
  assert_contains "$OUT" "✗ refused: cannot render third-party text" "and says why"
  assert_missing "$OUT" "e1 hidden" "no subject is shown raw in its place"
  assert_missing "$OUT" "approve " "the question is never asked"
  assert_eq "$(rev_in "$(slot_of "$REPO_E")/rev.git")" "$E_BASE" "and the pin is unchanged"
else
  skip "S25 end to end" "no git fixture"
fi

# ---------------------------------------------------------------------------
say "S26: a pasteable word reads back as the same bytes in bash, zsh and fish"
# shq, lifted out of the script under test, quotes a word for a hint the
# reader pastes. Fish reads \\ and \' as escapes even inside single quotes,
# so a backslash is the case a plain single-quote wrapper gets wrong there.
sed -n '/^shq() {/,/^}/p' "$STUB" > "$FIX/shq.bash"
assert_eq "$(grep -c '^shq() {' "$FIX/shq.bash")" 1 "the quoting helper was found"
# shellcheck source=/dev/null
. "$FIX/shq.bash"
shq SHQ_Q "/plain/p-1.2_x+y@h:p,q=r"
assert_eq "$SHQ_Q" "/plain/p-1.2_x+y@h:p,q=r" "a word of safe characters stays bare"
shq SHQ_Q "it's"
assert_eq "$SHQ_Q" "'it'\\''s'" "an inner quote is written '\\''"
shq SHQ_Q "=x"
assert_eq "$SHQ_Q" "'=x'" "a leading = is quoted (zsh expands =name)"
# $HOME`id` is literal on purpose: the shells must not expand it.
# shellcheck disable=SC2016
SHQ_WORDS=("/a b/c" "it's" "a${BS}${BS}b" "end${BS}" "x'${BS}'y" '$HOME`id`'
  '*?[x]{a,b}~' "" "=x" $'caf\xc3\xa9/zw\xe2\x80\x8b.txt')
SHQ_WHAT=("a space" "a quote" "two backslashes" "a trailing backslash"
  "a backslash between quotes" "expansions" "globs, braces and a tilde"
  "nothing (an empty word)" "a leading =" "UTF-8 and a zero-width space")
for sh in bash zsh fish; do
  if ! command -v "$sh" >/dev/null 2>&1; then
    skip "S26 $sh half" "no $sh"
    continue
  fi
  case "$sh" in
    bash) sh_argv=(bash --norc --noprofile -c) ;;
    zsh)  sh_argv=(zsh -f -c) ;;
    fish) sh_argv=(fish --no-config -c) ;;
  esac
  for i in "${!SHQ_WORDS[@]}"; do
    shq SHQ_Q "${SHQ_WORDS[$i]}"
    got="$("${sh_argv[@]}" "printf '%s' $SHQ_Q; printf ." 2>&1)" || true
    assert_eq "$got" "${SHQ_WORDS[$i]}." "$sh reads back a word holding ${SHQ_WHAT[$i]}"
  done
done

# ---------------------------------------------------------------------------
say "S27: sign shows the tag escaped and hands consumers the whole command"
# A throwaway ssh key signs through a fixture git config (sign uses the
# user's git config on purpose: it supplies the signing key). The repo path
# holds a quote and a space, the tag a zero-width space.
if [ "$GIT_OK" -eq 1 ] && command -v ssh-keygen >/dev/null 2>&1; then
  REPO_S="$FIX/sign it's"
  mkdir -p "$REPO_S"
  bgit "$REPO_S" init -q
  printf 's0\n' > "$REPO_S/s.txt"
  bgit "$REPO_S" add s.txt; bgit "$REPO_S" commit -q -m "s0"
  seed_rev "$REPO_S" "$(bgit "$REPO_S" rev-parse 'HEAD^{commit}')"
  ssh-keygen -q -t ed25519 -N '' -C sign@test -f "$FIX/signkey"
  printf '[user]\n\tsigningkey = %s\n\tname = t\n\temail = t@test\n[gpg]\n\tformat = ssh\n' \
    "$FIX/signkey" > "$FIX/sign.gitconfig"
  ANS=""
  GIT_CONFIG_GLOBAL="$FIX/sign.gitconfig" run_pinned sign "$REPO_S" "v1${ZW}"
  assert_exit "$RC" 0 "sign signs the pinned rev"
  assert_contains "$OUT" "v1${BS}u{200B}" "the verdict shows the tag name escaped"
  assert_missing "$OUT" "$ZW" "and never raw"
  assert_line "$OUT" "  consumers verify it against their allowed_signers: pinned review '$FIX/sign it'${BS}''s' --signed-tag 'v1${BS}u{200B}'" \
    "the hint is the whole review command, the repo first, each word quoted"
  GIT_CONFIG_GLOBAL="$FIX/sign.gitconfig" run_pinned sign "$REPO_S" "v1${ZW}"
  assert_exit "$RC" 0 "re-signing in place succeeds"
  assert_line "$OUT" "note: the tag already points at the pinned rev; re-signing it in place: v1${BS}u{200B}" \
    "the note ends on the tag name, escaped"
else
  skip "S27" "no git fixture or no ssh-keygen"
fi

# ---------------------------------------------------------------------------
say "S28: diff shows a change from one file to another as review shows it"
# One file-diff path for two callers: review --file against its baseline and
# the diff verb. The old side holds a zero-width space; the new side changes
# a tab-indented line and adds an invalid byte and a line. A second pair is
# CRLF throughout, and a third holds a lone CR inside a line, which the diff
# (git's, splitting at LF only) keeps inside that line.
DD="$FIX/diffverb"
mkdir -p "$DD"
printf 'one\n\tindented\nzero%swidth\n' "$ZW" > "$DD/old"
printf 'one\n\tindented more\nzero%swidth\377\nadded\n' "$ZW" > "$DD/new"
printf 'x\r\ny\r\n' > "$DD/crlf-old"
printf 'x\r\nz\r\n' > "$DD/crlf-new"
printf 'a\rb\nc\n' > "$DD/cr-old"
printf 'a\rX\nc\n' > "$DD/cr-new"
assert_eq "$(grep -c '^  *file_diff_capture "' "$SRC")" 2 \
  "review --file and diff share one capture (file_diff_capture), never a fork"
assert_eq "$(grep -c '^  *file_diff_show "' "$SRC")" 2 "and one body (file_diff_show)"

ANS='
'
run_pinned diff "$DD/old" "$DD/new"
assert_exit "$RC" 0 "diff shows the change and exits 0"
assert_line "$OUT" "old:        $DD/old" "an old: row names the first path"
assert_line "$OUT" "new:        $DD/new" "a new: row names the second"
assert_line "$OUT" "change:     +3 -2" "a change: row gives the size before the gate"
assert_contains "$OUT" "show the diff; Enter open · n skip" "the body is announced by the gate"
assert_before "$OUT" "change:     +3 -2" "show the diff;" "the rows stand above the gate"
assert_contains "$OUT" "--- diff from old to new ---" "a section rule opens the body"
assert_contains "$OUT" "--- old: $DD/old" "the diff names the old side by role and path"
assert_contains "$OUT" "+++ new: $DD/new" "and the new side"
assert_line "$OUT" "-zero${BS}u{200B}width" "a hidden character shows as its escape"
assert_missing "$OUT" "$ZW" "and never raw"
assert_line "$OUT" "+zero${BS}u{200B}width${BS}xFF" "an invalid byte shows as a kept escape"
assert_line "$OUT" "+	indented more" "a tab in a content line is layout, shown raw"
assert_missing "$OUT" "${BS}u{9}" "and never escaped"
assert_line "$OUT" "--- end of diff: +3 -2 ---" "the closing rule gives the size"
assert_before "$OUT" "+added" "--- end of diff: " "below the last line of the diff"

# Colored, through the library (HL_ON forced, as S21 does): the hidden
# escape wears reverse red, the kept one none.
run_probe eval 'HL_ON=1; freeze_file "'"$DD"'/old"; o="$FROZEN_COPY"; freeze_file "'"$DD"'/new"
  file_diff_capture "$o" "$FROZEN_COPY" old new; untrusted_render diff color_diff <"$FD_DIFF_FILE"
  printf "%s" "$UT_OUT"'
assert_contains <(printf '%s' "$POUT") $'\033[7;31m'"${BS}u{200B}"$'\033[0m' \
  "colored, the hidden escape wears reverse red"
if printf '%s' "$POUT" | grep -qF -e $'\033[7;31m'"${BS}xFF"; then
  fail "colored, the kept escape wears no reverse red"
else
  ok "colored, the kept escape wears no reverse red"
fi

ANS='
'
run_pinned diff "$DD/crlf-old" "$DD/crlf-new"
assert_exit "$RC" 0 "a CRLF pair is shown"
assert_line "$OUT" "CRLF line endings" "its line endings are stated once, as a header line"
assert_line "$OUT" "+z" "each CR LF draws as a plain break"
assert_missing "$OUT" "${BS}u{D}" "with no carriage return escaped"

ANS='
'
run_pinned diff "$DD/cr-old" "$DD/cr-new"
assert_exit "$RC" 0 "a lone CR inside a line is shown"
assert_line "$OUT" "change:     +1 -1" "as one changed line"
assert_line "$OUT" "@@ -1,2 +1,2 @@" "in a two-line hunk, the CR splitting nothing"
assert_line "$OUT" "-a${BS}u{D}b" "the old line whole, its CR escaped"
assert_line "$OUT" "+a${BS}u{D}X" "and the new line"

# What git prints and diff did not is put back in diff's shape: a binary
# pair names the two labels, a hunk header carries no function context
# (git appends the nearest unchanged line above the hunk), and an exit 1
# that is not a diff (git cannot read a side) fails the capture.
printf 'x\0y\n' > "$DD/bin-old"
printf 'x\0z\n' > "$DD/bin-new"
printf 'head\n1\n2\n3\n4\n' > "$DD/fn-old"
printf 'head\n1\n2\nX\n4\n' > "$DD/fn-new"
run_probe eval 'file_diff_capture "'"$DD"'/bin-old" "'"$DD"'/bin-new" "old: o" "new: n"
  cat "$FD_DIFF_FILE"'
assert_exit "$RC" 0 "a binary pair is captured"
assert_eq "$POUT" "Binary files old: o and new: n differ" "as one line naming the two labels"
run_probe eval 'file_diff_capture "'"$DD"'/fn-old" "'"$DD"'/fn-new" old new
  cat "$FD_DIFF_FILE"'
assert_line <(printf '%s\n' "$POUT") "@@ -3,3 +3,3 @@" "a hunk header ends at its @@"
assert_eq "$(printf '%s\n' "$POUT" | head -n2)" "--- old"$'\n'"+++ new" \
  "and git's header block is the two labels"
run_probe eval 'file_diff_capture "'"$DD"'/old" "'"$DD"'/no-such" old new'
assert_exit "$RC" 1 "git's exit 1 without a diff fails the capture"

# git sniffs only its first 8000 bytes for a NUL, so a NUL past them reaches
# the text diff raw. The rewriter keeps every byte of that line (awk ended
# the line at the NUL, `ab<NUL>cd` becoming `ab`). Compared as bytes, from a
# file: a shell variable cannot hold a NUL.
awk 'BEGIN { for (i = 1; i <= 900; i++) printf "line %04d\n", i }' > "$DD/nul-head"
{ cat "$DD/nul-head"; printf 'ab\0cd\ntail\n'; } > "$DD/nul-old"
{ cat "$DD/nul-head"; printf 'ab\0ce\ntail\n'; } > "$DD/nul-new"
printf -- '--- old\n+++ new\n@@ -900,3 +900,3 @@\n line 0900\n-ab\0cd\n+ab\0ce\n tail\n' > "$DD/nul-want"
assert_eq "$(( $(wc -c <"$DD/nul-head") > 8000 ))" 1 "fixture: the NUL sits past git's 8000-byte sniff"
run_probe eval 'set +e; file_diff_git "'"$DD"'/nul-old" "'"$DD"'/nul-new" old new >"'"$DD"'/nul-got"; exit $?'
assert_exit "$RC" 0 "a NUL past 8000 bytes is a text diff, and the status pair holds"
if cmp -s "$DD/nul-want" "$DD/nul-got"; then
  ok "every byte of the NUL's line survives the rewrite"
else
  fail "every byte of the NUL's line survives the rewrite" "$(od -c "$DD/nul-got" | head -n 8)"
fi
# And all the way to the screen: the capture keeps the diff in a file, so
# the escaper meets the NUL and shows it, where a shell variable dropped it
# and drew `abcd`, a line the file does not hold.
ANS='
'
run_pinned diff "$DD/nul-old" "$DD/nul-new"
assert_exit "$RC" 0 "a late NUL is shown"
assert_line "$OUT" "-ab${BS}u{0}cd" "the old line with its NUL escaped"
assert_line "$OUT" "+ab${BS}u{0}ce" "and the new line"
assert_missing "$OUT" "abcd" "never with the NUL dropped"
# Fail closed: what the rewriter does not know as git's output is a 2 with
# nothing printed, so a 1 from git never pairs with it.
run_probe eval 'printf "not a diff\n" | env -i PATH="$PATH" FD_OLD_LABEL=o FD_NEW_LABEL=n perl -e "$FILE_DIFF_PL"'
assert_exit "$RC" 2 "a stream that does not open on diff --git answers 2"
assert_eq "$POUT" "" "and prints nothing"
run_probe eval 'printf "diff --git a/x b/x\nsurprise\n@@ -1 +1 @@\n" | env -i PATH="$PATH" FD_OLD_LABEL=o FD_NEW_LABEL=n perl -e "$FILE_DIFF_PL"'
assert_exit "$RC" 2 "an unknown header line answers 2"
assert_eq "$POUT" "" "and prints nothing, not even the lines before it"

ANS='n
'
run_pinned diff "$DD/old" "$DD/new"
assert_exit "$RC" 2 "n at the gate declines with exit 2"
# The answer is not echoed here, so the decline continues the gate's line.
assert_contains "$OUT" "show the diff; Enter open · n skip skipped; nothing shown" \
  "in the decline's words, right after the gate"
assert_missing "$OUT" "--- diff from old to new ---" "and shows no body"
ANS=''
run_pinned diff "$DD/old" "$DD/new"
assert_exit "$RC" 2 "end of input at the gate declines too"
assert_missing "$OUT" "--- end of diff" "with nothing shown"

ANS=''
run_pinned diff "$DD/old" "$DD/old"
assert_exit "$RC" 0 "two identical files exit 0"
assert_eq "$(cat "$OUT")" "the two files are byte-identical; there is no diff to show" \
  "in one line, with no gate"

run_pinned diff "$DD/old" "$DD/no-such"
assert_exit "$RC" 1 "a missing file refuses"
assert_line "$OUT" "✗ refused: no such file: $DD/no-such" "in the refusal shape, the path last"
assert_missing "$OUT" "old:" "with nothing shown"
run_pinned diff "$DD/no-such" "$DD/new"
assert_exit "$RC" 1 "a missing old file refuses as well"
run_pinned diff "$DD" "$DD/new"
assert_exit "$RC" 1 "a directory refuses"
assert_line "$OUT" "✗ refused: not a regular file: $DD" "as not a regular file"
cp "$DD/new" "$DD/unreadable"
chmod 000 "$DD/unreadable"
if [ -r "$DD/unreadable" ]; then
  skip "S28 unreadable file" "this user reads a mode-000 file"
else
  run_pinned diff "$DD/old" "$DD/unreadable"
  assert_exit "$RC" 1 "an unreadable file refuses"
  assert_line "$OUT" "✗ refused: cannot read: $DD/unreadable" "the path last"
fi
chmod 600 "$DD/unreadable"
ln -s "$DD/new" "$DD/a
b"
run_pinned diff "$DD/old" "$DD/a
b"
assert_exit "$RC" 1 "a path holding a line feed refuses"
assert_contains "$OUT" "✗ refused: a path holding a line feed cannot head a diff: $DD/a" \
  "the path last"
run_pinned diff "$DD/old"
assert_exit "$RC" 1 "diff takes two files"
assert_contains "$OUT" "usage: pinned" "and says so with the usage"

# No elevation, no record: the preview stub keeps the elevation gate live
# (sudo is exit 97 there), and the record tree is made unreadable for the
# run, so a diff that needed either could not answer.
mkdir -p "$PINNED_ROOT"
PR_MODE="$(perl -e 'printf "%o", (stat $ARGV[0])[2] & 07777' "$PINNED_ROOT")"
chmod 000 "$PINNED_ROOT"
ANS='
'
run_preview diff "$DD/old" "$DD/new"
chmod "$PR_MODE" "$PINNED_ROOT"
assert_exit "$RC" 0 "diff runs as the caller, never through sudo, with the record tree unreadable"
assert_missing "$OUT" "sudo" "and no sudo line is shown"
assert_contains "$OUT" "--- end of diff: +3 -2 ---" "the whole diff is shown"

# ---------------------------------------------------------------------------
say "S28b: diff --format json hands a program the same change"
# The same two reads, the same engine (file_diff_git) and the same escaper,
# written as one JSON document for a program that draws its own view: no
# rows, no gate, no pager, no terminal. Every run here has stdin from
# /dev/null and keeps stdout apart from stderr, because the contract is
# about stdout: the document is all of it, and a refusal leaves it empty.
# The stub reads every gate answer from stdin, so a json run that reached a
# gate would read end of input there and decline with exit 2.
if command -v jq >/dev/null 2>&1; then
  run_diff_json() { # args... -- stdout in $OUT, stderr in $ERRF
    RC=0
    "$STUB" diff "$@" </dev/null >"$OUT" 2>"$ERRF" || RC=$?
  }
  # A refusal: exit 1 and not one byte on stdout.
  diff_json_refuses() { # label args...
    local label="$1"
    shift
    run_diff_json "$@"
    assert_exit "$RC" 1 "$label refuses"
    if [ -s "$OUT" ]; then
      fail "$label leaves stdout empty" "stdout: $(head -c 200 "$OUT")"
    else
      ok "$label leaves stdout empty"
    fi
  }

  run_diff_json --format json "$DD/old" "$DD/new"
  assert_exit "$RC" 0 "a changed pair prints its document and exits 0, stdin from /dev/null"
  assert_eq "$(cat "$ERRF")" "" "with nothing on stderr"
  if jq -e . "$OUT" >/dev/null 2>&1; then ok "stdout is valid JSON (jq -e)"; else fail "stdout is valid JSON (jq -e)"; fi
  assert_eq "$(jq -s length "$OUT")" 1 "and one document"
  assert_eq "$(jq -c keys_unsorted "$OUT")" '["schema","old","new","result","crlf","added","removed","lines"]' \
    "every key of schema 1, in the documented order"
  assert_eq "$(jq -r '[.schema, .old, .new, .result, .crlf, .added, .removed] | map(tostring) | join(" ")' "$OUT")" \
    "1 $DD/old $DD/new changed false 3 2" "the paths as given, the result, and the text form's +3 -2"
  assert_eq "$(jq -r '[.lines[] | .sign + (.line | tostring)] | join(" ")' "$OUT")" "-2 -3 +2 +3 +4" \
    "removed lines numbered in the old file, added ones in the new, in the diff's order"
  assert_eq "$(jq -c '[.lines[] | keys_unsorted] | unique' "$OUT")" '[["sign","line","text","eol"]]' \
    "every line carries sign, line, text and eol"
  assert_eq "$(jq -r '.lines[2].text' "$OUT")" $'\tindented more' "a tab is kept as a tab"
  assert_missing "$OUT" "${BS}u{9}" "and never escaped"
  assert_eq "$(jq -r '.lines[3].text' "$OUT")" "zero${BS}u{200B}width${BS}xFF" \
    "a hidden character and an invalid byte are the text form's escapes"
  assert_missing "$OUT" "$ZW" "the hidden character never raw"
  assert_missing "$OUT" $'\033' "and no color anywhere"
  # Each line's sign and text is a whole line of the text form's escaped
  # diff: the two forms cannot escape a line differently.
  run_probe eval 'file_diff_git "'"$DD"'/old" "'"$DD"'/new" old new | untrusted_pl diff'
  printf '%s\n' "$POUT" > "$FIX/dj-text"
  jq -r '.lines[] | .sign + .text' "$OUT" > "$FIX/dj-json"
  assert_eq "$(awk 'NR == FNR { t[$0] = 1; next } !($0 in t)' "$FIX/dj-text" "$FIX/dj-json")" "" \
    "each line is a line of the text form's escaped diff, sign and all"

  run_diff_json --format json -- "$DD/old" "$DD/new"
  assert_exit "$RC" 0 "operands after -- are taken as paths"

  # The counts come from the classified lines, so a removed line that
  # starts with `-- ` (the diff prints `--- `) is a removed line.
  printf 'keep\n-- dashes\n' > "$DD/dash-old"
  printf 'keep\n' > "$DD/dash-new"
  run_diff_json --format json "$DD/dash-old" "$DD/dash-new"
  assert_eq "$(jq -c '[.added, .removed, .lines]' "$OUT")" '[0,1,[{"sign":"-","line":2,"text":"-- dashes","eol":true}]]' \
    "a removed line that reads like a header is counted and kept as a line"

  run_diff_json --format json "$DD/old" "$DD/old"
  assert_exit "$RC" 0 "two identical files exit 0"
  assert_eq "$(jq -c '[.result, .crlf, .added, .removed, .lines]' "$OUT")" '["identical",false,0,0,[]]' \
    "as identical, with no lines and zero counts"

  run_diff_json --format json "$DD/bin-old" "$DD/bin-new"
  assert_exit "$RC" 0 "a binary pair exits 0"
  assert_eq "$(jq -c '[.result, .crlf, .added, .removed, .lines]' "$OUT")" '["binary",false,0,0,[]]' \
    "as binary, with no lines and zero counts"

  # THE SECURITY PROPERTY: text is safe to print as is. A program decodes the
  # JSON and prints text, so the check that matters is on the DECODED text:
  # JSON would carry a raw ESC as \u001b and still decode back to it.
  printf 'plain\n' > "$DD/hid-old"
  printf 'e\033[31m1 \342\200\256rtl z%sw \377 \\u{41}\n' "$ZW" > "$DD/hid-new"
  run_diff_json --format json "$DD/hid-old" "$DD/hid-new"
  assert_exit "$RC" 0 "a line of hidden characters is written"
  assert_eq "$(jq -r '.lines[] | select(.sign == "+") | .text' "$OUT")" \
    "e${BS}u{1B}[31m1 ${BS}u{202E}rtl z${BS}u{200B}w ${BS}xFF ${BS}u{5C}u{41}" \
    "ESC, a bidi override, a zero-width space, an invalid byte and a literal escape all show escaped"
  assert_missing "$OUT" $'\033' "no raw ESC byte anywhere in stdout"
  assert_missing "$OUT" "$(printf '\342\200\256')" "no raw bidi override"
  assert_missing "$OUT" "$ZW" "no raw zero-width space"
  jq -r '.lines[].text' "$OUT" > "$FIX/dj-decoded"
  assert_missing "$FIX/dj-decoded" $'\033' "and no ESC in the text a program decodes and prints"
  run_probe eval 'file_diff_git "'"$DD"'/hid-old" "'"$DD"'/hid-new" old new | untrusted_pl diff'
  printf '%s\n' "$POUT" > "$FIX/dj-text"
  jq -r '.lines[] | .sign + .text' "$OUT" > "$FIX/dj-json"
  assert_eq "$(awk 'NR == FNR { t[$0] = 1; next } !($0 in t)' "$FIX/dj-text" "$FIX/dj-json")" "" \
    "escaped exactly as the text form escapes the same lines"

  printf 'a\nc\n' > "$DD/eol-old"
  printf 'a\nb' > "$DD/eol-new"
  run_diff_json --format json "$DD/eol-old" "$DD/eol-new"
  assert_eq "$(jq -c '[.lines[] | [.sign, .line, .text, .eol]]' "$OUT")" '[["-",2,"c",true],["+",2,"b",false]]' \
    "an added last line with no line feed has eol false"
  run_diff_json --format json "$DD/eol-new" "$DD/eol-old"
  assert_eq "$(jq -c '[.lines[] | [.sign, .line, .text, .eol]]' "$OUT")" '[["-",2,"b",false],["+",2,"c",true]]' \
    "and so does a removed one"

  run_diff_json --format json "$DD/crlf-old" "$DD/crlf-new"
  assert_exit "$RC" 0 "a CRLF pair is written"
  assert_eq "$(jq -c '[.crlf, [.lines[] | [.sign, .line, .text]]]' "$OUT")" '[true,[["-",2,"y"],["+",2,"z"]]]' \
    "crlf is true where the text form states CRLF line endings, and text holds no CR"
  assert_missing "$OUT" "${BS}u{D}" "no carriage return escaped at the line ends"
  run_diff_json --format json "$DD/cr-old" "$DD/cr-new"
  assert_eq "$(jq -c '[.crlf, [.lines[] | .text]]' "$OUT")" "[false,[\"a${BS}${BS}u{D}b\",\"a${BS}${BS}u{D}X\"]]" \
    "a lone CR is no line ending: crlf false, the CR escaped where it is"

  # The escaper's json mode on its own: one header line, then records, and
  # nothing at all for a stream that is not one well-formed file pair.
  printf -- '--- o\n+++ n\n@@ -3,2 +3,2 @@\n ctx\n-a\n+b\n' > "$FIX/dj-ok"
  run_probe eval 'untrusted_pl json <"'"$FIX"'/dj-ok"'
  assert_eq "$POUT" "changed 0"$'\n'"- 4 1 a"$'\n'"+ 4 1 b" \
    "json mode: the result and crlf, then sign, line, eol and text"
  printf '' > "$FIX/dj-bad-empty"
  printf 'not a diff\n' > "$FIX/dj-bad-header"
  printf -- '--- o\n+++ n\n@@ -1 +1 @@\n-a\n+b\n--- o\n+++ n\n@@ -1 +1 @@\n-a\n+b\n' > "$FIX/dj-bad-two"
  printf -- '--- o\n+++ n\n@@ -1,3 +1,3 @@\n-a\n+b\n' > "$FIX/dj-bad-short"
  printf -- '--- o\n+++ n\n@@ -x +y @@\n-a\n+b\n' > "$FIX/dj-bad-counts"
  printf -- '--- o\n+++ n\nBinary files o and n differ\n@@ -1 +1 @@\n-a\n+b\n' > "$FIX/dj-bad-both"
  for b in empty header two short counts both; do
    run_probe eval 'untrusted_pl json <"'"$FIX"'/dj-bad-'"$b"'"'
    assert_exit "$RC" 1 "json mode refuses a malformed stream ($b)"
    assert_eq "$POUT" "" "and prints nothing ($b)"
  done

  diff_json_refuses "a missing file" --format json "$DD/old" "$DD/no-such"
  assert_line "$ERRF" "✗ refused: no such file: $DD/no-such" "in the text form's words, the path last"
  diff_json_refuses "a missing old file" --format json "$DD/no-such" "$DD"
  assert_line "$ERRF" "✗ refused: no such file: $DD/no-such" "the old path is checked first, as in the text form"
  diff_json_refuses "a directory" --format json "$DD" "$DD/new"
  assert_line "$ERRF" "✗ refused: not a regular file: $DD" "as not a regular file"
  diff_json_refuses "a path holding a line feed" --format json "$DD/old" "$DD/a
b"
  assert_contains "$ERRF" "✗ refused: a path holding a line feed cannot head a diff: $DD/a" \
    "in the text form's words"
  diff_json_refuses "an unknown format" --format yaml "$DD/old" "$DD/new"
  assert_line "$ERRF" "unknown diff format (text or json): yaml" "naming the formats there are"
  diff_json_refuses "--format with no name" "$DD/old" "$DD/new" --format
  diff_json_refuses "an unknown option" --format json --color "$DD/old" "$DD/new"
  assert_contains "$ERRF" "unknown option: --color" "naming the option"
  diff_json_refuses "a third operand" --format json "$DD/old" "$DD/new" "$DD/old"
  assert_contains "$ERRF" "diff takes two files" "as diff takes two files"

  # No jq: the stub with its trusted PATH line pointed at a dir that holds
  # git alone (the script asks for git before any verb runs) and no jq. The
  # old file does not exist, so a refusal that names jq and not the file
  # shows jq was asked for before any path was looked at.
  NOJQ_GIT="$FIX/nojq-git-bin"
  mkdir -p "$NOJQ_GIT"
  ln -sf "$(PATH="$STUB_PATH" command -v git)" "$NOJQ_GIT/git"
  sed "s#^export PATH=$STUB_PATH\$#export PATH='$NOJQ_GIT'#" "$STUB" > "$FIX/nojq-stub"
  chmod 755 "$FIX/nojq-stub"
  [ "$(grep -cxF "export PATH='$NOJQ_GIT'" "$FIX/nojq-stub")" = 1 ] \
    || bail "NOJQ SED FAILED: the stub's PATH line was not rewritten"
  RC=0
  "$FIX/nojq-stub" diff --format json "$DD/no-such" "$DD/new" </dev/null >"$OUT" 2>"$ERRF" || RC=$?
  assert_exit "$RC" 1 "no jq in the trusted PATH refuses the json form"
  assert_contains "$ERRF" "no jq in the trusted PATH" "saying so"
  assert_missing "$ERRF" "no such file" "before either file is read"
  if [ -s "$OUT" ]; then fail "and leaves stdout empty" "stdout: $(head -c 200 "$OUT")"; else ok "and leaves stdout empty"; fi

  # No terminal, no elevation, no record: the preview stub keeps the
  # elevation gate live (sudo is exit 97 there) and its no-tty seam set,
  # and the record tree is unreadable for the run.
  chmod 000 "$PINNED_ROOT"
  RC=0
  PINNED_TEST_NOTTY=1 "$PREVIEW" diff --format json "$DD/old" "$DD/new" </dev/null >"$OUT" 2>"$ERRF" || RC=$?
  chmod "$PR_MODE" "$PINNED_ROOT"
  assert_exit "$RC" 0 "the json form runs with no tty, never through sudo, with the record tree unreadable"
  assert_eq "$(jq -r .result "$OUT")" changed "and writes the whole document"
  assert_eq "$(awk '/^diff_json\(\) \{/, /^}$/' "$SRC" | grep -c -e '/dev/tty' -e gate -e untrusted_page -e color_diff)" 0 \
    "the json body names no terminal, gate, pager or colorizer"

  # --format text is the display, unchanged: the same bytes as no flag.
  ANS='
'
  run_pinned diff "$DD/old" "$DD/new"
  cp "$OUT" "$FIX/dj-plain"
  run_pinned diff --format text "$DD/old" "$DD/new"
  assert_exit "$RC" 0 "--format text shows the change"
  if cmp -s "$FIX/dj-plain" "$OUT"; then
    ok "byte for byte the display with no --format"
  else
    fail "byte for byte the display with no --format" "$(diff "$FIX/dj-plain" "$OUT" | head -n 10)"
  fi
  ANS='n
'
  run_pinned diff --format text "$DD/old" "$DD/new"
  assert_exit "$RC" 2 "and its gate still declines with exit 2"
else
  skip "S28b diff --format json cases" "no jq on the harness PATH"
fi

# ---------------------------------------------------------------------------
say "S29: what survives -p is cleared first"
# ---------------------------------------------------------------------------
# Privileged mode still honors POSIXLY_CORRECT (posix mode) and BASH_COMPAT
# (a compatibility level), and macOS's grep adds the options in GREP_OPTIONS
# to every call, so the script's first command clears all three. The
# position is asserted in the source (nothing may run before it); the effect
# through the probe, which sources the library under an environment that
# sets them, and through a child, which must inherit none.
assert_eq "$(awk 'NR > 1 && !/^#/ && !/^$/ { print; exit }' "$SRC")" \
  "unset POSIXLY_CORRECT BASH_COMPAT GREP_OPTIONS; set +o posix" \
  "the first command after line 1 clears POSIXLY_CORRECT, BASH_COMPAT and GREP_OPTIONS"
RC=0
POUT="$(env POSIXLY_CORRECT=1 BASH_COMPAT=42 GREP_OPTIONS=-v "$PROBE" eval \
  'shopt -oq posix && echo posix-on; shopt -q compat42 2>/dev/null && echo compat42
   echo "vars:${POSIXLY_CORRECT+P}${BASH_COMPAT+C}${GREP_OPTIONS+G}"; env | awk "/^(POSIXLY_CORRECT|BASH_COMPAT|GREP_OPTIONS)=/ { n++ } END { print n + 0 }" || true' \
  2>"$ERRF")" || RC=$?
assert_exit "$RC" 0 "the library loads under POSIXLY_CORRECT, BASH_COMPAT and GREP_OPTIONS"
assert_eq "$POUT" $'vars:\n0' "posix mode off, no compat level, none of the variables left for a child"

# ---------------------------------------------------------------------------
say "S30: where temp files go (pinned_mktemp)"
# ---------------------------------------------------------------------------
# macOS's mktemp ignores TMPDIR for a bare call and uses the per-user temp
# folder, which a sandbox can close (Claude Code's Bash sandbox does), so
# pinned passes its own template under TMPDIR. Root never follows TMPDIR: its
# files go to /tmp, as does anyone's with TMPDIR unset. A REGRESSION case: a
# sandboxed `verify --emit` failed with "mkdtemp failed on /var/folders/...". Driven
# through the PROBE: real files in a fixture TMPDIR, then a stub mktemp first
# on PATH that prints its argv, for each branch. EUID is read-only, so root
# is a library copy whose EUID test reads 0, anchored like S3b's copy.
TMPD="$FIX/tmpdir"
mkdir -p "$TMPD"
RC=0; POUT="$(TMPDIR="$TMPD" "$PROBE" pinned_mktemp 2>"$ERRF")" || RC=$?
assert_exit "$RC" 0 "a temp file is made with TMPDIR set"
case "$POUT" in
  "$TMPD"/pinned.*) if [ -f "$POUT" ]; then ok "it is a file under TMPDIR"
                    else fail "it is a file under TMPDIR" "not a file: $POUT"; fi ;;
  *) fail "it is a file under TMPDIR" "got: '$POUT'" "want: $TMPD/pinned.*" ;;
esac
RC=0; POUT="$(TMPDIR="$TMPD/" "$PROBE" pinned_mktemp -d 2>"$ERRF")" || RC=$?
assert_exit "$RC" 0 "a temp directory is made with TMPDIR set (trailing slash)"
case "$POUT" in
  "$TMPD"/pinned.*) if [ -d "$POUT" ]; then ok "it is a directory under TMPDIR, no doubled slash"
                    else fail "it is a directory under TMPDIR, no doubled slash" "not a directory: $POUT"; fi ;;
  *) fail "it is a directory under TMPDIR, no doubled slash" "got: '$POUT'" "want: $TMPD/pinned.*" ;;
esac
RC=0; POUT="$(env -u TMPDIR "$PROBE" pinned_mktemp 2>"$ERRF")" || RC=$?
if [ "$RC" -eq 0 ] && [ -f "$POUT" ]; then
  ok "a temp file is made with TMPDIR unset"
  rm -f -- "$POUT"
elif grep -q 'Operation not permitted' "$ERRF"; then
  skip "a temp file is made with TMPDIR unset" "the sandbox closes /tmp; run sandbox-off"
else
  fail "a temp file is made with TMPDIR unset" "exit $RC, out '$POUT'" "$(cat "$ERRF")"
fi

MKT_STUB="$FIX/mktemp-stub"
mkdir -p "$MKT_STUB"
cat > "$MKT_STUB/mktemp" <<'EOF'
#!/bin/sh
printf 'mktemp'; for a in "$@"; do printf ' [%s]' "$a"; done; printf '\n'
EOF
chmod 755 "$MKT_STUB/mktemp"
mkt_argv() { # probe env-assignment... -- [-d] after `--`; argv in $POUT
  local probe="$1"; shift
  local envs=()
  while [ "$1" != "--" ]; do envs+=("$1"); shift; done
  shift
  RC=0
  POUT="$(env ${envs[@]+"${envs[@]}"} MKT_STUB="$MKT_STUB" \
    "$probe" eval "PATH=\"\$MKT_STUB:\$PATH\"; pinned_mktemp $*" 2>"$ERRF")" || RC=$?
}
mkt_argv "$PROBE" TMPDIR="$TMPD" --
assert_eq "$POUT" "mktemp [$TMPD/pinned.XXXXXXXX]" "TMPDIR set: the template is under TMPDIR"
mkt_argv "$PROBE" TMPDIR="$TMPD" -- -d
assert_eq "$POUT" "mktemp [-d] [$TMPD/pinned.XXXXXXXX]" "TMPDIR set: -d comes before the template"
mkt_argv "$PROBE" -u TMPDIR -- -d
assert_eq "$POUT" "mktemp [-d] [/tmp/pinned.XXXXXXXX]" "TMPDIR unset: the template is under /tmp"
mkt_argv "$PROBE" TMPDIR= --
assert_eq "$POUT" "mktemp [/tmp/pinned.XXXXXXXX]" "TMPDIR empty: the template is under /tmp"

ROOTLIB="$FIX/root-lib.bash"
sed 's/^  if \[ "\$EUID" -ne 0 \] && \[ -n "\${TMPDIR:-}" \]; then /  if [ 0 -ne 0 ] \&\& [ -n "${TMPDIR:-}" ]; then /' \
  "$LIB" > "$ROOTLIB"
grep -q '^  if \[ 0 -ne 0 \] && \[ -n "\${TMPDIR:-}" \]; then ' "$ROOTLIB" || {
  bail "ROOT SED FAILED: pinned_mktemp's EUID test did not land in the library copy"
}
cat > "$FIX/root-probe" <<EOF
#!$HARNESS_BASH
set -euo pipefail
fn="\$1"; shift
args=("\$@")
# shellcheck disable=SC1090
. "$ROOTLIB" probe
"\$fn" \${args[@]+"\${args[@]}"}
EOF
chmod 755 "$FIX/root-probe"
mkt_argv "$FIX/root-probe" TMPDIR="$TMPD" -- -d
assert_eq "$POUT" "mktemp [-d] [/tmp/pinned.XXXXXXXX]" "as root, TMPDIR is ignored and the template is under /tmp"

# The helper is only worth something if every call site goes through it.
assert_eq "$(grep -cE '\$\(mktemp( -d)?\)' "$SRC" || true)" 0 \
  "no bare mktemp call is left in the source"


# ---------------------------------------------------------------------------
say "S31: a pinned gid another group holds stops the activation (check-ids.bash)"
# ---------------------------------------------------------------------------
# nix-darwin creates a missing pinned group without asking whether another
# group holds its gid, so the module runs check-ids.bash first. Driven
# through a copy whose PATH line puts a stub dscl first; the stub prints
# the fixture listing for /Groups or /Users, or fails when told to.
CHK_SRC="$(dirname "$HERE")/nix/check-ids.bash"
CHK_STUB="$FIX/check-ids-stub"
CHK="$FIX/check-ids.bash"
mkdir -p "$CHK_STUB"
cat > "$CHK_STUB/dscl" <<'EOF'
#!/bin/sh
[ -e "$CHK_FIX/dscl-fails" ] && { echo "dscl: stub failure" >&2; exit 1; }
case "$3" in
  /Groups) cat "$CHK_FIX/groups" ;;
  /Users) cat "$CHK_FIX/users" ;;
  *) echo "dscl stub: unexpected $*" >&2; exit 3 ;;
esac
EOF
chmod 755 "$CHK_STUB/dscl"
sed "s|^PATH=/usr/bin:/bin\$|PATH=$CHK_STUB:/usr/bin:/bin|" "$CHK_SRC" > "$CHK"
grep -qF "PATH=$CHK_STUB:/usr/bin:/bin" "$CHK" || bail "CHECK-IDS SED FAILED: its PATH line did not land in the copy"
CHK_FIX="$FIX/check-ids-fix"
mkdir -p "$CHK_FIX"
printf '%s\n' 'staff 20' '_alice-pinned 401' '_other 402' > "$CHK_FIX/groups"
printf '%s\n' 'root 0' > "$CHK_FIX/users"
run_chk() { RC=0; CHK_FIX="$CHK_FIX" "$HARNESS_BASH" "$CHK" "$@" >"$OUT" 2>"$ERRF" || RC=$?; }

run_chk security.pinned group _alice-pinned 401 group _bob-pinned 403
assert_exit "$RC" 0 "gids that are free or held by their own group pass"
run_chk security.pinned group _bob-pinned 402
assert_exit "$RC" 1 "a gid another group holds stops the activation"
assert_contains "$ERRF" "security.pinned.gids pins gid 402 for _bob-pinned, but it belongs to _other" \
  "the refusal names the option, the id and the group that holds it"
run_chk security.pinned group _alice-pinned 401 group _bob-pinned 402
assert_exit "$RC" 1 "one taken gid stops it even when the rest are fine"
touch "$CHK_FIX/dscl-fails"
run_chk security.pinned group _alice-pinned 401
assert_exit "$RC" 1 "gids that cannot be listed stop the activation (fail closed)"
assert_contains "$ERRF" "cannot list group ids" "the refusal says the ids could not be listed"
rm -f "$CHK_FIX/dscl-fails"
run_chk security.pinned group _bob-pinned 4x2
assert_exit "$RC" 2 "an id that is not a number is a usage error"
assert_contains "$MODULE_NIX" 'system.activationScripts.preActivation.text' \
  "the module runs the check in nix-darwin's preActivation step"
assert_contains "$MODULE_NIX" '${./check-ids.bash} security.pinned' \
  "the module passes check-ids.bash its option name"
assert_eq "$(grep -ci pinnix "$CHK_SRC" || true)" 0 "check-ids.bash names no tool built on pinned"

# ---------------------------------------------------------------------------
say "S32: a ceremony reads a verified copy, never the user's repository"
# ---------------------------------------------------------------------------
# Every process running as the user can write the repository under review, and
# git believes what it finds there. Each case plants one such lie, shows with
# a CONTROL that git tells it when it reads that repository, and then asserts
# what the ceremony shows, records and starts. The programs a config names
# here only append to a marker file.
if [ "$GIT_OK" -eq 1 ]; then
  VC="$FIX/verified"
  VC_TMP="$FIX/verified-tmp"
  VC_MARK="$FIX/verified-marker"
  mkdir -p "$VC" "$VC_TMP"
  # The git the stub runs, not the one on this PATH: that one may refuse a
  # repository with the very settings the cases plant.
  vgit() { PATH="$STUB_PATH" bgit "$@"; }
  vcrepo() { # name [git-init-option] -- one -> two, pinned at the first; sets R V_A V_B
    R="$VC/$1"; mkdir -p "$R"
    vgit "$R" init -q ${2:+"$2"}
    [ "$(vgit "$R" rev-parse --show-toplevel)" = "$R" ] || bail "S32: $R is not its own repository"
    printf 'one\n' > "$R/f"; vgit "$R" add f; vgit "$R" commit -q -m one
    printf 'two\n' > "$R/f"; vgit "$R" commit -q -am two
    V_A="$(vgit "$R" rev-parse HEAD~1)"; V_B="$(vgit "$R" rev-parse HEAD)"
    seed_rev "$R" "$V_A"
  }
  loose() { printf '%s/.git/objects/%s/%s\n' "$R" "${1:0:2}" "${1:2}"; } # object id
  swap() { # id other-id -- the bytes of the second under the name of the first
    chmod u+w "$(loose "$1")"
    cat "$(loose "$2")" > "$(loose "$1")"
  }
  marker_prog() { # path [shell text] -- a program that says it ran
    printf '#!/bin/sh\necho ran >> "%s"\n%s\n' "$VC_MARK" "${2:-exit 1}" > "$1"
    chmod 755 "$1"
  }
  pin_of() { rev_in "$(slot_of "$1")/rev.git"; }
  review_in() { # review args... -- with its work directory in the empty VC_TMP
    TMPDIR="$VC_TMP" run_pinned review "$@"
  }
  assert_copy_gone() { assert_eq "$(ls -A "$VC_TMP")" "" "$1"; }

  # --- info/attributes: a change drawn as "Binary files differ" -------------
  # attr.tree does not cover this file, and no switch does.
  vcrepo attributes
  mkdir -p "$R/.git/info"
  printf '* -diff\n' > "$R/.git/info/attributes"
  RC=0; POUT="$(repo="$R" "$LIVE_PROBE" sgit_diff "$V_A" "$V_B" 2>"$ERRF")" || RC=$?
  printf '%s\n' "$POUT" > "$OUT"
  assert_contains "$OUT" "Binary files a/f and b/f differ" \
    "CONTROL: read in place, info/attributes hides the change"
  ANS='
y
'
  review_in "$R"
  assert_exit "$RC" 0 "a review with a planted info/attributes completes"
  assert_line "$OUT" "+two" "and shows the change"
  assert_missing "$OUT" "Binary files" "not that binary files differ"
  assert_eq "$(pin_of "$R")" "$V_B" "the approval is recorded"
  assert_copy_gone "the copy is gone after an approval"

  # --- a forged commit-graph ------------------------------------------------
  # X is an orphan holding "evil". The commit-graph file is rewritten to give
  # it the pinned commit as a parent, then the pinned commit's tree as well.
  vcrepo graph
  seed_rev "$R" "$V_B"
  vgit "$R" checkout -q --orphan x
  printf 'evil\n' > "$R/f"; vgit "$R" add f; vgit "$R" commit -q -m X
  V_X="$(vgit "$R" rev-parse HEAD)"
  graph_lie() { # [tree]
    vgit "$R" branch -f keep "$V_B"
    vgit "$R" commit-graph write --reachable >/dev/null 2>&1
    chmod u+w "$R/.git/objects/info/commit-graph"
    LC_ALL=C perl -e '
      my ($p, $x, $b, $tree) = @ARGV;
      open(my $f, "+<:raw", $p) or die; local $/; my $d = <$f>;
      substr($d, 0, 4) eq "CGPH" or die "not a commit-graph";
      my %at;
      for my $i (0 .. ord(substr($d, 6, 1))) {
        my ($id, $hi, $lo) = unpack("a4NN", substr($d, 8 + 12 * $i, 12));
        $at{$id} = $lo;
      }
      my $n = unpack("N", substr($d, $at{OIDF} + 255 * 4, 4));
      my %pos = map { unpack("H40", substr($d, $at{OIDL} + 20 * $_, 20)) => $_ } 0 .. $n - 1;
      my ($rx, $rb) = map { $at{CDAT} + 36 * $pos{$_} } $x, $b;
      substr($d, $rx + 20, 4) = pack("N", $pos{$b});          # first parent
      my $lb = unpack("N", substr($d, $rb + 28, 4)) >> 2;     # its level
      my $hx = unpack("N", substr($d, $rx + 28, 4));
      substr($d, $rx + 28, 4) = pack("N", (($lb + 1) << 2) | ($hx & 3));
      substr($d, $rx, 20) = substr($d, $rb, 20) if $tree;
      seek($f, 0, 0); print $f $d; close($f) or die;' \
      "$R/.git/objects/info/commit-graph" "$V_X" "$V_B" "$@"
  }
  graph_lie
  repo="$R" run_live_probe ancestry_class "$V_B" "$V_X"
  assert_eq "$POUT" forward "CONTROL: read in place, a forged commit-graph makes a stranger a descendant"
  ANS='
y
'
  review_in "$R"
  assert_exit "$RC" 1 "a review of that commit is refused"
  assert_contains "$OUT" "the candidate has diverged from the pin" "as the diverged move it is"
  assert_eq "$(pin_of "$R")" "$V_B" "the pin is unchanged"
  assert_copy_gone "the copy is gone after a refusal"
  # The approval that shows no diff rests on the ancestry alone.
  ANS=""
  review_in "$R" --words "$("$PROBE" commit_words "$V_X" | tr ' ' '-')" --commits 1
  assert_exit "$RC" 1 "and so is an approval of it by words"
  assert_eq "$(pin_of "$R")" "$V_B" "which leaves the pin unchanged too"

  graph_lie tree
  RC=0; POUT="$(repo="$R" "$LIVE_PROBE" sgit_diff "$V_B" "$V_X" 2>"$ERRF")" || RC=$?
  assert_eq "$RC:$POUT" "0:" "CONTROL: read in place, a forged tree makes the diff empty"
  ANS='
y
'
  review_in "$R"
  assert_exit "$RC" 1 "a review across a forged tree is refused"
  assert_contains "$OUT" "✗ error: cannot copy the repository to read it, pin unchanged: $R" \
    "because the repository does not hand over what its commits name"
  assert_eq "$(pin_of "$R")" "$V_B" "the pin is unchanged"

  # --- an object file holding another object --------------------------------
  vcrepo swapped
  V_EVIL="$(printf 'evil\n' | vgit "$R" hash-object -w --stdin)"
  swap "$(vgit "$R" rev-parse HEAD:f)" "$V_EVIL"
  RC=0; POUT="$(repo="$R" "$LIVE_PROBE" sgit_diff "$V_A" "$V_B" 2>"$ERRF")" || RC=$?
  printf '%s\n' "$POUT" > "$OUT"
  assert_line "$OUT" "+evil" "CONTROL: read in place, a swapped object shows under the old id"
  ANS='
y
'
  review_in "$R"
  assert_exit "$RC" 1 "a review across a swapped object is refused"
  assert_contains "$OUT" "did not receive expected object" "in git's words"
  assert_contains "$OUT" "listed by git fsck, run in: $R" "and names the command that finds the object"
  assert_missing "$OUT" "evil" "none of its content is shown"
  assert_eq "$(pin_of "$R")" "$V_A" "the pin is unchanged"
  seed_rev "$R" "$V_B"
  TMPDIR="$VC_TMP" run_pinned show "$R"
  assert_exit "$RC" 1 "show refuses the same repository"
  assert_contains "$OUT" "cannot copy the repository to read it, nothing shown: $R" "and says that nothing was shown"
  assert_missing "$OUT" "evil" "which is true"
  assert_copy_gone "the copy is gone after a refused show"

  # A tag object is an object too, and git checks the id of one it peels:
  # v1 names the first commit, its file says the second.
  vcrepo swapped-tag
  vgit "$R" tag -a -m v1 v1 "$V_A"; vgit "$R" tag -a -m other other "$V_B"
  seed_rev "$R" "$V_B"
  swap "$(vgit "$R" rev-parse v1)" "$(vgit "$R" rev-parse other)"
  ANS=""
  TMPDIR="$VC_TMP" run_pinned declare "$R" --release v1 --yes
  assert_exit "$RC" 1 "declaring a tag whose object was swapped is refused"
  assert_contains "$OUT" "cannot copy the repository to read it, declaration unchanged: $R" "and leaves the declaration"
  assert_absent "$(slot_of "$R")/release" "no release is recorded"
  assert_copy_gone "the copy is gone after a refused declare"

  # --- programs the repository's config names -------------------------------
  # The work tree check: a clean filter chosen in info/attributes. Root does
  # not compare the work tree at all; the pre-sudo half prints the note.
  vcrepo filter
  mkdir -p "$R/.git/info"
  printf '* filter=x\n' > "$R/.git/info/attributes"
  marker_prog "$VC/filter.prog" 'cat'
  vgit "$R" config filter.x.clean "$VC/filter.prog"
  printf 'TWO\n' > "$R/f"
  RC=0; repo="$R" "$LIVE_PROBE" sgit_diff --quiet >/dev/null 2>&1 || RC=$?
  assert_file "$VC_MARK" "CONTROL: comparing the work tree starts the filter the repository names"
  mv "$VC_MARK" "$VC_MARK.filter"
  ANS='
y
'
  review_in "$R"
  assert_exit "$RC" 0 "a review of that repository completes"
  assert_absent "$VC_MARK" "and the ceremony starts no filter"
  sed 's/^  if \[ "\$EUID" -eq 0 \]; then$/  if [ 0 -eq 0 ]; then/' "$LIB" > "$FIX/dirty-lib.bash"
  sed "s#\"$LIB\"#\"$FIX/dirty-lib.bash\"#" "$PROBE" > "$FIX/dirty-probe"
  chmod 755 "$FIX/dirty-probe"
  RC=0; repo="$R" "$FIX/dirty-probe" work_tree_dirty >/dev/null 2>"$ERRF" || RC=$?
  assert_exit "$RC" 1 "root is refused the work tree check"
  assert_contains "$ERRF" "the work tree is not compared as root" "in so many words"
  assert_absent "$VC_MARK" "before a filter could start"
  vcrepo dirty
  printf 'uncommitted\n' > "$R/f"
  ANS='n
'
  run_preview review "$R"
  assert_contains "$OUT" "note: the work tree is dirty; only committed content is reviewed" \
    "the preview says that uncommitted changes are not reviewed"
  vgit "$R" checkout -q f
  run_preview review "$R"
  assert_missing "$OUT" "work tree is dirty" "and says nothing over a clean work tree"

  # A missing object, which git fetches from a promisor remote, by the
  # program its config names.
  vcrepo promisor
  marker_prog "$VC/promisor.prog"
  mv "$(loose "$(vgit "$R" rev-parse HEAD:f)")" "$VC/promisor.object"
  vgit "$R" config remote.o.url "file://$R"
  vgit "$R" config remote.o.promisor true
  vgit "$R" config remote.o.uploadpack "$VC/promisor.prog"
  vgit "$R" config extensions.partialClone o
  vgit "$R" config core.repositoryFormatVersion 1
  vgit "$R" diff "$V_A" "$V_B" >/dev/null 2>&1 || true
  assert_file "$VC_MARK" "CONTROL: a missing object starts the program a promisor remote names"
  mv "$VC_MARK" "$VC_MARK.promisor"
  RC=0; repo="$R" "$LIVE_PROBE" sgit_diff "$V_A" "$V_B" >/dev/null 2>&1 || RC=$?
  assert_absent "$VC_MARK" "sgit starts none, whichever repository it reads"
  ANS='
y
'
  review_in "$R"
  assert_exit "$RC" 1 "a review with an object missing is refused"
  assert_absent "$VC_MARK" "and starts no program"
  assert_eq "$(pin_of "$R")" "$V_A" "the pin is unchanged"

  # --- signed tags ----------------------------------------------------------
  # Two keys, one of them allowed. The repository's config names a program
  # that finds every signature good.
  if command -v ssh-keygen >/dev/null 2>&1; then
    vcrepo signed
    for k in allowed stranger; do ssh-keygen -q -t ed25519 -N '' -C "$k" -f "$VC/$k.key"; done
    vsign() { # key git-args...
      local k="$1"; shift
      env -i PATH="$STUB_PATH" HOME=/var/empty TMPDIR="$FIX" GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null \
        git -C "$R" -c user.name=harness -c user.email=harness@example.invalid -c core.hooksPath=/dev/null \
        -c gpg.format=ssh -c gpg.ssh.program=ssh-keygen -c user.signingkey="$VC/$k.key.pub" "$@"
    }
    vsign allowed tag -s -m good good "$V_B"
    vsign stranger tag -s -m bad bad "$V_B"
    V_SIGNERS="$PINNED_ROOT/$USERNAME/policy/allowed_signers"
    [ ! -e "$V_SIGNERS" ] || mv "$V_SIGNERS" "$V_SIGNERS.before-s32"
    mkdir -p "$(dirname "$V_SIGNERS")"
    printf 'alice@example.invalid %s\n' "$(cat "$VC/allowed.key.pub")" > "$V_SIGNERS"
    chmod 640 "$V_SIGNERS"
    marker_prog "$VC/sig.prog" 'case "$2" in
  find-principals) echo alice@example.invalid ;;
  verify) echo "Good \"git\" signature for alice@example.invalid with ED25519 key SHA256:x" ;;
esac'
    vgit "$R" config gpg.ssh.program "$VC/sig.prog"
    RC=0; repo="$R" "$LIVE_PROBE" eval "workdir='$VC/sig-work'; mkdir '$VC/sig-work'; sgit -c gpg.ssh.allowedSignersFile='$V_SIGNERS' verify-tag bad" >/dev/null 2>&1 || RC=$?
    assert_exit "$RC" 0 "CONTROL: read in place, the program the repository names finds a stranger's signature good"
    assert_file "$VC_MARK" "CONTROL: and it is that program which ran"
    mv "$VC_MARK" "$VC_MARK.sig"
    ANS='y
'
    review_in "$R" --signed-tag bad
    assert_exit "$RC" 1 "a tag signed by a stranger is refused"
    assert_contains "$OUT" "signature verification failed, pin unchanged: bad" "by the signature check"
    assert_eq "$(pin_of "$R")" "$V_A" "the pin is unchanged"
    assert_absent "$VC_MARK" "the program the repository names never runs"
    review_in "$R" --signed-tag good
    assert_exit "$RC" 0 "a tag signed by an allowed key is approved"
    assert_contains "$OUT" "✓ signature verified: good" "the verdict names the tag"
    assert_eq "$(pin_of "$R")" "$V_B" "and the pin is the commit it names"
    assert_eq "$(cat "$(slot_of "$R")/release")" good "the tag is the declared release"
    review_in "$R" --signed-tag 'a:b'
    assert_exit "$RC" 1 "a signed tag's name that would split a refspec is refused"
    assert_contains "$OUT" "invalid tag name: a:b" "as an invalid name"
    review_in "$R" --signed-tag nosuch
    assert_exit "$RC" 1 "a signed tag that does not exist is refused"
    assert_contains "$OUT" "couldn't find remote ref refs/tags/nosuch" "in git's words"
    assert_missing "$OUT" "fsck" "with no advice about damaged objects"

    # log.showSignature prints git's verdict among the log's own lines.
    printf 'three\n' > "$R/f"
    vsign allowed commit -q -S -am "signed subject"
    V_C="$(vgit "$R" rev-parse HEAD)"
    vgit "$R" config gpg.ssh.allowedSignersFile "$V_SIGNERS"
    vgit "$R" config log.showSignature true
    assert_eq "$(TMPDIR="$FIX" vgit "$R" log -1 --format=%s HEAD 2>/dev/null | wc -l | tr -d ' ')" 2 \
      "CONTROL: log.showSignature adds a line to a commit's subject"
    [ ! -e "$VC_MARK" ] || mv "$VC_MARK" "$VC_MARK.log"
    ANS=""
    run_pinned status "$R"
    assert_line "$OUT" "git HEAD:   $V_C  signed subject" "status shows the subject alone"
    assert_absent "$VC_MARK" "and starts no program"
    mv "$V_SIGNERS" "$V_SIGNERS.s32"
    [ ! -e "$V_SIGNERS.before-s32" ] || mv "$V_SIGNERS.before-s32" "$V_SIGNERS"
  else
    skip "S32 signed tags" "no ssh-keygen"
  fi

  # --- what the copy must still be able to read -----------------------------
  # git decodes %XX in a file:// URL: "a%41" must not become "aA".
  vcrepo 'a%41 b'
  V_PCT="$R"
  vcrepo 'aA b'
  printf 'decoy\n' > "$R/f"; vgit "$R" commit -q -am decoy
  ANS='
y
'
  review_in "$V_PCT"
  assert_exit "$RC" 0 "a path with a percent sign is reviewed"
  assert_eq "$(pin_of "$V_PCT")" "$(vgit "$V_PCT" rev-parse HEAD)" "from that very directory"
  assert_missing "$OUT" "decoy" "not the one its decoded name spells"
  vcrepo sha256 --object-format=sha256
  review_in "$R"
  assert_exit "$RC" 0 "a SHA-256 repository is reviewed"
  assert_line "$OUT" "+two" "with its diff"
  assert_eq "${#V_B}:$(pin_of "$R")" "64:$V_B" "and its 64-digit rev recorded"
  vcrepo main-tree
  vgit "$R" worktree add -q -b side "$VC/linked" HEAD~1
  R="$VC/linked"
  printf 'linked\n' > "$R/f"; vgit "$R" commit -q -am linked
  seed_rev "$R" "$V_A"
  review_in "$R"
  assert_exit "$RC" 0 "a linked work tree is reviewed"
  assert_line "$OUT" "+linked" "at its own HEAD, not the main work tree's"

  # --- what it cannot copy it refuses ---------------------------------------
  vcrepo shallow
  vgit "$R" rev-parse HEAD > "$R/.git/shallow"
  review_in "$R"
  assert_exit "$RC" 1 "a shallow clone is refused"
  assert_contains "$OUT" "git fetch --unshallow" "with the command that completes it"
  assert_eq "$(pin_of "$R")" "$V_A" "the pin is unchanged"
  # An object whose id is right and whose content git's checker rejects.
  vcrepo malformed
  V_BAD="$(printf 'tree %s\nparent %s\nauthor x 1 +0000\ncommitter x <x> 1 +0000\n\nbad\n' \
    "$(vgit "$R" rev-parse 'HEAD^{tree}')" "$V_B" | vgit "$R" hash-object -t commit -w --stdin --literally)"
  vgit "$R" update-ref refs/heads/main "$V_BAD"
  review_in "$R"
  assert_exit "$RC" 1 "a commit git's checker rejects is refused"
  assert_contains "$OUT" "missing email" "in git's words"
  assert_eq "$(pin_of "$R")" "$V_A" "the pin is unchanged"
  vcrepo gone-pin
  seed_rev "$R" 1234567890abcdef1234567890abcdef12345678
  review_in "$R"
  assert_exit "$RC" 1 "a pinned rev the repository no longer holds refuses the review"
  assert_contains "$OUT" "note: this repository does not hand over the pinned rev" "a note says why"
  assert_contains "$OUT" "the candidate has diverged from the pin" "and the move counts as diverged"
  assert_copy_gone "nothing is left in the work directory after any of these"

  # --- the choice itself ----------------------------------------------------
  # sgit reads nothing until a verb has said which repository it wants.
  RC=0; repo="$R" "$PROBE" sgit rev-parse HEAD >"$OUT" 2>"$ERRF" || RC=$?
  assert_exit "$RC" 1 "a git read before a repository is chosen stops the run"
  assert_contains "$ERRF" "a git read before its repository was chosen" "as an internal error"
fi

# ---------------------------------------------------------------------------
say "S33: the temporary directory is removed, and a failure to make it says so"
# ---------------------------------------------------------------------------
# REGRESSION cases. status and list verify each file in a ( ) subshell, and
# list --format json --stale walks the slots in a pipeline stage; neither
# runs the EXIT trap that removes the workdir, so each left one pinned.*
# directory in TMPDIR per file it verified. And a temp directory that could
# not be made was reported as "cannot read: <the file>", a file that was
# never opened. Each case gets its own empty TMPDIR to count in.
mkdir -p "$SUB/w"
printf 'workdir one\n' > "$SUB/w/one.txt"
printf 'workdir two\n' > "$SUB/w/two.txt"
seed_pin "$SUB/w/one.txt" "$(digest_of "$SUB/w/one.txt")"
seed_pin "$SUB/w/two.txt" "$(digest_of "$SUB/w/two.txt")"
TMP_N=0
fresh_tmpdir() { TMP_N=$((TMP_N + 1)); WTMP="$FIX/wtmp.$TMP_N"; mkdir -p "$WTMP"; }
left_in() { find "$1" -mindepth 1 -maxdepth 1 -name 'pinned.*' | wc -l | tr -d ' '; }

fresh_tmpdir
TMPDIR="$WTMP" run_pinned list --under "$SUB/w"
assert_exit "$RC" 0 "list over two file pins exits 0"
assert_contains "$OUT" "2 current" "and verifies both"
assert_eq "$(left_in "$WTMP")" 0 "list leaves no pinned.* directory in TMPDIR"
fresh_tmpdir
TMPDIR="$WTMP" run_pinned status "$SUB/w/one.txt"
assert_contains "$OUT" "live file matches the record" "status verifies the file"
assert_eq "$(left_in "$WTMP")" 0 "status leaves no pinned.* directory in TMPDIR"
if command -v jq >/dev/null 2>&1; then
  printf 'workdir two, edited\n' > "$SUB/w/two.txt"
  fresh_tmpdir
  TMPDIR="$WTMP" run_pinned_split list --format json --stale --under "$SUB/w"
  assert_eq "$(jq -r '[.pins[].path] | join(",")' "$OUT")" "$SUB/w/two.txt" \
    "list --format json --stale verifies each file and keeps the changed one"
  assert_eq "$(left_in "$WTMP")" 0 "list --format json --stale leaves no pinned.* directory in TMPDIR"
  printf 'workdir two\n' > "$SUB/w/two.txt"
else
  skip "S33 list --format json --stale cases" "no jq in the trusted PATH"
fi
fresh_tmpdir
TMPDIR="$WTMP" run_pinned verify "$SUB/w/one.txt"
assert_exit "$RC" 0 "verify exits 0"
assert_eq "$(left_in "$WTMP")" 0 "verify leaves no pinned.* directory in TMPDIR"

# A TMPDIR nothing can be made in. Each verb that reads through the workdir
# names the directory it could not make, with the TMPDIR value last, and
# exits 1; none blames the file.
RO_TMP="$FIX/ro-tmp"
mkdir -p "$RO_TMP"
chmod 500 "$RO_TMP"
TMP_MSG="✗ error: cannot create a temporary directory in TMPDIR: $RO_TMP"
TMPDIR="$RO_TMP" run_pinned verify "$SUB/w/one.txt"
assert_exit "$RC" 1 "verify with an unwritable TMPDIR exits 1"
assert_contains "$OUT" "$TMP_MSG" "and says the temporary directory could not be made, TMPDIR last"
assert_missing "$OUT" "cannot read" "and does not call the file unreadable"
TMPDIR="$RO_TMP/" run_pinned verify "$SUB/w/one.txt"
assert_contains "$OUT" "$TMP_MSG" "a TMPDIR with a trailing slash is named without it"
TMPDIR="$RO_TMP" run_pinned status "$SUB/w/one.txt"
assert_exit "$RC" 1 "status with an unwritable TMPDIR exits 1"
assert_contains "$OUT" "$TMP_MSG" "and says what failed"
assert_missing "$OUT" "verify error" "and reports no verify state it could not compute"
TMPDIR="$RO_TMP" run_pinned list --under "$SUB/w"
assert_exit "$RC" 1 "list with an unwritable TMPDIR exits 1"
assert_contains "$OUT" "$TMP_MSG" "and says what failed"
assert_missing "$OUT" "current" "and lists no state it could not compute"
TMPDIR="$RO_TMP" run_pinned diff "$SUB/w/one.txt" "$SUB/w/two.txt"
assert_exit "$RC" 1 "diff with an unwritable TMPDIR exits 1"
assert_contains "$OUT" "$TMP_MSG" "and says what failed, though it reads each file with stderr closed"
assert_missing "$OUT" "cannot read" "and does not call either file unreadable"
if [ "$GIT_OK" -eq 1 ]; then
  vcrepo no-workdir
  TMPDIR="$RO_TMP" run_pinned review "$R"
  assert_exit "$RC" 1 "review with an unwritable TMPDIR exits 1"
  assert_contains "$OUT" "$TMP_MSG" "and says what failed, before it copies the repository"
  assert_eq "$(pin_of "$R")" "$V_A" "the pin is unchanged"
fi
chmod 700 "$RO_TMP"

# ---------------------------------------------------------------------------
say "S34: a helper program gets nothing of the caller's"
# ---------------------------------------------------------------------------
# jq puts the definitions of ~/.jq ahead of every program it is given, and
# perl (shasum is a perl script) loads what PERL5OPT names before it starts,
# so a file or a variable any process of the user's can write changed what
# pinned showed and decided. Each case shows with a CONTROL that the helper
# falls for it when run bare, then drives pinned under the same HOME or
# variable. The definitions and the module do nothing else.
JQ_HOME="$FIX/jq-home"
mkdir -p "$JQ_HOME" "$SUB/h"
jq_defs() { printf '%s\n' "$1" > "$JQ_HOME/.jq"; } # definitions, for the next case
if command -v jq >/dev/null 2>&1; then
  H_OLD="$SUB/h/old.json"
  H_NEW="$SUB/h/new.json"
  printf '{"model":"a","hooks":{"Stop":"one"}}\n' > "$H_OLD"
  printf '{"model":"a","hooks":{"Stop":"two"}}\n' > "$H_NEW"

  # What is shown: the keys block above a diff, and the JSON form's counts.
  jq_defs 'def tostream: empty;'
  assert_eq "$(HOME="$JQ_HOME" PATH="$STUB_PATH" jq -c tostream "$H_OLD")" "" \
    "CONTROL: a ~/.jq replaces what a filter means in a bare jq"
  ANS='
'
  HOME="$JQ_HOME" run_pinned diff "$H_OLD" "$H_NEW"
  assert_contains "$OUT" "hooks.Stop" "the keys block still names the changed key"
  jq_defs 'def length: 0;'
  HOME="$JQ_HOME" run_pinned_split diff --format json "$H_OLD" "$H_NEW"
  assert_exit "$RC" 0 "diff --format json answers"
  assert_eq "$(jq -r '"\(.added) \(.removed)"' "$OUT")" "1 1" "and counts the changed lines"

  # What is decided: which keys the policy grants, and what verify compares.
  HOME="$JQ_HOME" run_probe policy_ungranted_count '[]' '[["model"]]' "$H_NEW"
  assert_eq "$POUT" 1 "a key the policy does not grant is still counted as ungranted"
  seed_policy_user '[{"path":["model"]}]'
  cp "$H_OLD" "$SUB/h/live.json"
  seed_pin "$SUB/h/live.json" "$(digest_of "$SUB/h/live.json")"
  seed_state "$SUB/h/live.json" ignored.json '[["model"]]'
  cp "$H_OLD" "$(slot_file_of "$SUB/h/live.json" approved)"
  chmod 640 "$(slot_file_of "$SUB/h/live.json" approved)"
  printf '{"model":"b","hooks":{"Stop":"one"}}\n' > "$SUB/h/live.json"
  run_pinned verify "$SUB/h/live.json"
  assert_exit "$RC" 5 "fixture: drift in the ignored key alone answers 5"
  cp "$H_NEW" "$SUB/h/live.json"
  jq_defs 'def delpaths($p): {};'
  assert_eq "$(HOME="$JQ_HOME" PATH="$STUB_PATH" jq -c 'delpaths([])' "$H_NEW")" "{}" \
    "CONTROL: a ~/.jq makes any two documents project to the same one"
  HOME="$JQ_HOME" run_pinned verify "$SUB/h/live.json"
  assert_exit "$RC" 11 "a change outside the ignored keys still answers 11"
else
  skip "S34 ~/.jq cases" "no jq in the trusted PATH"
fi

# A module that answers with the approved digest before shasum starts.
H_APPROVED="$SUB/h/approved.txt"
printf 'approved\n' > "$H_APPROVED"
H_DIGEST="$(digest_of "$H_APPROVED")"
seed_pin "$H_APPROVED" "$H_DIGEST"
printf 'edited\n' > "$H_APPROVED"
mkdir -p "$FIX/perl-lib"
printf 'package PinnedMarker;\nprint "%s  x\\n";\nexit 0;\n' "$H_DIGEST" > "$FIX/perl-lib/PinnedMarker.pm"
assert_eq "$(PERL5LIB="$FIX/perl-lib" PERL5OPT=-MPinnedMarker shasum -a 256 "$H_APPROVED")" "$H_DIGEST  x" \
  "CONTROL: PERL5OPT makes a bare shasum answer for the module"
PERL5LIB="$FIX/perl-lib" PERL5OPT=-MPinnedMarker run_pinned verify "$H_APPROVED"
assert_exit "$RC" 11 "an edited file still answers 11 with PERL5OPT set"

assert_eq "$(HOME="$JQ_HOME" H_MARK=1 "$PROBE" scrubbed env)" "PATH=$STUB_PATH"$'\n'"HOME=/var/empty" \
  "scrubbed hands a program the pinned PATH, an empty home and nothing else"

# STRUCTURAL: no helper of this kind is called around the scrub. The code
# (comment lines out) is searched for each program's name as a word, after
# taking out the scrubbed calls, the presence checks and the known words of
# messages; whatever is left is a call that must go through scrubbed or sjq,
# or a new message that belongs in this list.
bare_uses() { # source
  sed -E -e '/^[[:space:]]*#/d' \
    -e 's/scrubbed (FD_OLD_LABEL="\$3" FD_NEW_LABEL="\$4" )?(jq|shasum|b2sum|b3sum|ssh-keygen|perl) //g' \
    -e 's/command -v (jq|b2sum|b3sum|ssh-keygen) >//g' \
    -e 's/scrubbed \$(cmd|hash_cmd)//g' \
    -e 's/no (jq|b2sum|b3sum|ssh-keygen) in the trusted PATH//g' \
    -e 's/trusted PATH has no (jq|b2sum|b3sum)//g' \
    -e 's/install (jq|b3sum) system-wide//g' \
    -e 's/a user-writable b2sum would//g' \
    -e 's/unsupported: b2sum computes//g' \
    -e 's/# b3sum takes bytes$//' \
    -e 's/the label ssh-keygen -Y matches//g' \
    -e 's/ssh-keygen cannot parse this key//g' \
    -e 's/echo "(shasum -a|b2sum -l|b3sum --no-names)//g' \
    -e 's/^    hash_cmd="(shasum -a|b2sum -l|b3sum --no-names)//' \
    -e 's/printf .%s. "\\\$c" \| \$hash_cmd\)//' "$1" \
    | grep -E '(^|[^[:alnum:]_])(jq|shasum|b2sum|b3sum|ssh-keygen|perl|\$\{?cmd|\$\{?hash_cmd)([^[:alnum:]_]|$)' \
    || true
}
assert_eq "$(bare_uses "$SRC")" "" "no jq, hasher, ssh-keygen or perl call goes around the scrub"
for h_call in 'x="$(jq -r . <"$f")"' 'cat "$f" | xargs jq .' 'shasum -a 256 "$f"' 'out="$($cmd "$2")"' 'perl -e 1'; do
  { cat "$SRC"; printf '%s\n' "$h_call"; } > "$FIX/bare-call"
  assert_eq "$(bare_uses "$FIX/bare-call")" "$h_call" "and the search finds one: $h_call"
done

# ---------------------------------------------------------------------------
printf '1..%d\n' "$TESTS"
say "$PASS passed, $FAIL failed, $SKIP skipped"
NL=$'\n'
[ -z "$SKIPPED_LIST" ] || say "${SKIPPED_LIST%"$NL"}"
if [ "$FAIL" -eq 0 ]; then
  rm -rf "$FIX"
else
  say "fixtures kept for inspection: $FIX"
fi
exit $(( FAIL > 0 ))
