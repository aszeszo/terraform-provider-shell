// Copyright (c) 2024 aszeszo
// SPDX-License-Identifier: MPL-2.0

package shell

// ShellHelpers is a portable POSIX-sh snippet defining helper functions used
// by the embedded default scripts. Inspired by pyinfra's fact commands, it
// tries multiple tools so the scripts work across GNU coreutils, BSD,
// illumos, busybox, and other minimal environments.
const ShellHelpers = `
_tfsh_sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    digest=$(sha256sum < "$1") || return 1
  elif command -v shasum >/dev/null 2>&1; then
    digest=$(shasum -a 256 < "$1") || return 1
  elif command -v openssl >/dev/null 2>&1; then
    digest=$(openssl dgst -sha256 -r < "$1") || return 1
  else
    digest=$(sha256 -q < "$1") || return 1
  fi
  printf '%s' "${digest%% *}"
}

_tfsh_perm() {
  stat -c %a -- "$1" 2>/dev/null \
    || stat -f %Lp -- "$1" 2>/dev/null \
    || perl -e 'printf "%o\n", (stat shift)[2] & 07777' "$1" 2>/dev/null \
    || (ls -ld -- "$1" 2>/dev/null | awk 'NR==1{print $1}')
}

_tfsh_owner() {
  stat -c %U -- "$1" 2>/dev/null \
    || stat -f %Su -- "$1" 2>/dev/null \
    || (ls -ld -- "$1" 2>/dev/null | awk 'NR==1{print $3}')
}

_tfsh_group() {
  stat -c %G -- "$1" 2>/dev/null \
    || stat -f %Sg -- "$1" 2>/dev/null \
    || (ls -ld -- "$1" 2>/dev/null | awk 'NR==1{print $4}')
}

_tfsh_owner_id() {
  stat -c %u -- "$1" 2>/dev/null \
    || stat -f %u -- "$1" 2>/dev/null \
    || (ls -ldn -- "$1" 2>/dev/null | awk 'NR==1{print $3}')
}

_tfsh_group_id() {
  stat -c %g -- "$1" 2>/dev/null \
    || stat -f %g -- "$1" 2>/dev/null \
    || (ls -ldn -- "$1" 2>/dev/null | awk 'NR==1{print $4}')
}

_tfsh_b64dec() {
  if base64 -d </dev/null >/dev/null 2>&1; then base64 -d; else base64 -D; fi
}

_tfsh_dirname() {
  case "$1" in
    */*) DIR=${1%/*}; DIR=${DIR:-/} ;;
    *) DIR=. ;;
  esac
}

_tfsh_parent() {
  _tfsh_dirname "$1"
  if [ ! -d "$DIR" ]; then
    mkdir -p -- "$DIR"
    chmod "$SHELL_VAR_directory_permission" "$DIR"
  fi
}

_tfsh_guard() {
  if [ -L "$1" ]; then
    [ "$2" = link ] || exit 1
  elif [ -e "$1" ]; then
    case "$2" in
      file) [ -f "$1" ] || exit 1 ;;
      directory) [ -d "$1" ] || exit 1 ;;
      *) exit 1 ;;
    esac
  else
    # A missing leaf must have a searchable, existing ancestor.
    _tfsh_dirname "$1"
    while [ ! -e "$DIR" ]; do
      [ ! -L "$DIR" ] && [ "$DIR" != / ] && [ "$DIR" != . ] || exit 1
      _tfsh_dirname "$DIR"
    done
    [ -d "$DIR" ] && [ -x "$DIR" ] || exit 1
  fi
}

_tfsh_owner_change() {
  p=$1
  shift
  if [ -n "$SHELL_VAR_owner" ]; then
    chown "$@" "$SHELL_VAR_owner${SHELL_VAR_group:+:$SHELL_VAR_group}" "$p"
  elif [ -n "$SHELL_VAR_group" ]; then
    chgrp "$@" "$SHELL_VAR_group" "$p"
  fi
}

_tfsh_metadata() {
  PERM=$(_tfsh_perm "$1")
  OWNER=$(_tfsh_owner "$1")
  GROUP=$(_tfsh_group "$1")
  UID_NUM=$(_tfsh_owner_id "$1")
  GID_NUM=$(_tfsh_group_id "$1")
  METADATA=$(printf '"permission":"%s","owner":"%s","group":"%s","owner_id":"%s","group_id":"%s"' \
    "$PERM" "$OWNER" "$GROUP" "$UID_NUM" "$GID_NUM")
}
`
