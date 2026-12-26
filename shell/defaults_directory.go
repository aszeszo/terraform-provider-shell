// SPDX-License-Identifier: MPL-2.0
package shell

const DefaultDirectoryScript = "set -eu\n" + ShellHelpers + `
DEST="$SHELL_VAR_path"
_tfsh_guard "$DEST" directory
case "$SHELL_ACTION" in
  create|update)
    umask 077
    mkdir -p -- "$DEST"
    _tfsh_owner_change "$DEST"
    chmod "$SHELL_VAR_directory_permission" "$DEST"
    ;;
  read)
    [ -d "$DEST" ] || exit 0
    _tfsh_metadata "$DEST"
    printf '{%s}\n' "$METADATA"
    ;;
  delete)
    [ -d "$DEST" ] || exit 0
    if [ "$SHELL_VAR_force_destroy" = true ]; then
      resolved=$(CDPATH='' cd -P "$DEST" && pwd -P)
      case "$resolved" in ""|/|"$PWD") exit 1 ;; esac
      rm -rf -- "$DEST"
    else
      rmdir -- "$DEST"
    fi
    ;;
esac
`

const DefaultDirectoryReadScript = "set -eu\n" + ShellHelpers + `
DEST="$SHELL_VAR_path"
_tfsh_guard "$DEST" directory
if [ ! -d "$DEST" ]; then
  echo '{"exists":false}'
  exit 0
fi
_tfsh_metadata "$DEST"
printf '{"exists":true,%s,"entries_base64":[' "$METADATA"
if [ "$SHELL_VAR_list_entries" = true ]; then
  [ -r "$DEST" ] && [ -x "$DEST" ] || exit 1
  comma=''
  for item in "$DEST"/* "$DEST"/.[!.]* "$DEST"/..?*; do
    [ -e "$item" ] || [ -L "$item" ] || continue
    encoded=$(printf '%s' "${item##*/}" | base64)
    printf '%s"%s"' "$comma" "$(printf '%s' "$encoded" | tr -d '\r\n')"
    comma=','
  done
fi
printf ']}\n'
`
