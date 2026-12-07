#!/bin/bash -p
# check-ids.bash -- refuse a pinned group or user id that another name holds.
#
#   check-ids.bash OPTION KIND NAME ID [KIND NAME ID ...]
#
# Run as root by the nix-darwin module (system.activationScripts.
# preActivation), before nix-darwin's own groups and users steps. Those
# steps create a missing group with the pinned gid without asking whether
# another group already holds it, so a taken gid would be shared silently,
# and with it every file that group owns. This script stops the activation
# first. KIND is `group` (checked against PrimaryGroupID) or `user`
# (UniqueID). OPTION names the module's option prefix for the message, for
# example security.pinned.
#
# Exit 0 when every id is free or already held by its own name, 1 when one
# is held by another name or the ids cannot be listed (fail closed), 2 on a
# usage error.
set -euo pipefail
PATH=/usr/bin:/bin
export PATH

usage() {
  printf 'usage: check-ids.bash OPTION KIND NAME ID [KIND NAME ID ...]\n' >&2
  exit 2
}

[ $# -ge 4 ] || usage
option="$1"
shift
[ $(($# % 3)) -eq 0 ] || usage

groups_list=""
users_list=""
listed_groups=0
listed_users=0
bad=0

while [ $# -gt 0 ]; do
  kind="$1" name="$2" id="$3"
  shift 3
  case "$id" in ''|*[!0-9]*) usage ;; esac
  case "$kind" in
    group)
      if [ "$listed_groups" -eq 0 ]; then
        groups_list="$(dscl . -list /Groups PrimaryGroupID)" || {
          printf 'error: %s: cannot list group ids to check the pinned ones; activation stopped before any change\n' "$option" >&2
          exit 1
        }
        listed_groups=1
      fi
      list="$groups_list" what=gid opt=gids
      ;;
    user)
      if [ "$listed_users" -eq 0 ]; then
        users_list="$(dscl . -list /Users UniqueID)" || {
          printf 'error: %s: cannot list user ids to check the pinned ones; activation stopped before any change\n' "$option" >&2
          exit 1
        }
        listed_users=1
      fi
      list="$users_list" what=uid opt=uids
      ;;
    *) usage ;;
  esac
  others="$(printf '%s\n' "$list" | awk -v id="$id" -v n="$name" '$2 == id && $1 != n { printf "%s%s", sep, $1; sep = ", " }')"
  if [ -n "$others" ]; then
    printf 'error: %s.%s pins %s %s for %s, but it belongs to %s; pin a free id or set allocateIds = true. Activation stopped before any change.\n' \
      "$option" "$opt" "$what" "$id" "$name" "$others" >&2
    bad=1
  fi
done

exit "$bad"
