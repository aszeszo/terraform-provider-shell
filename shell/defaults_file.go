// SPDX-License-Identifier: MPL-2.0
package shell

const DefaultFileScript = "set -eu\n" + ShellHelpers + `
DEST="$SHELL_VAR_filename"
_tfsh_guard "$DEST" file
case "$SHELL_ACTION" in
  create|update)
    umask 077
    _tfsh_parent "$DEST"
    TMP=$(mktemp "$DIR/.tfshell.XXXXXXXX")
    trap 'rm -f -- "$TMP"' EXIT
    trap 'exit 1' HUP INT TERM
    printf '%s' "$SHELL_VAR_content_base64" | _tfsh_b64dec > "$TMP"
    SHA=$(_tfsh_sha256 "$TMP")
    [ "$SHA" = "$SHELL_VAR_expected_sha256" ] || exit 1
    if [ -f "$DEST" ] && [ "$(_tfsh_sha256 "$DEST")" = "$SHA" ]; then
      _tfsh_owner_change "$DEST"
      chmod "$SHELL_VAR_file_permission" "$DEST"
    else
      _tfsh_owner_change "$TMP"
      chmod "$SHELL_VAR_file_permission" "$TMP"
      mv -f -- "$TMP" "$DEST"
    fi
    [ "$(_tfsh_sha256 "$DEST")" = "$SHA" ] || exit 1
    PERM=$(_tfsh_perm "$DEST")
    [ "$((0$PERM))" = "$((0$SHELL_VAR_file_permission))" ] || exit 1
    ;;
  read)
    [ -f "$DEST" ] || exit 0
    SHA=$(_tfsh_sha256 "$DEST")
    _tfsh_metadata "$DEST"
    printf '{"sha256":"%s",%s}\n' "$SHA" "$METADATA"
    ;;
  delete)
    rm -f -- "$DEST"
    ;;
esac
`

const fileRead = "set -eu\n" + ShellHelpers + `
DEST="$SHELL_VAR_filename"
_tfsh_guard "$DEST" file
if [ ! -f "$DEST" ]; then
  echo '{"exists":false}'
  exit 0
fi
[ "$(wc -c < "$DEST")" -le 8388608 ] || exit 1
CONTENT=$(base64 < "$DEST")
CONTENT=$(printf '%s' "$CONTENT" | tr -d '\r\n')
_tfsh_metadata "$DEST"
`

const DefaultFileReadScript = fileRead + `
printf '{"exists":true,"content_base64":"%s",%s}\n' "$CONTENT" "$METADATA"
`

const DefaultSensitiveFileReadScript = fileRead + `
printf '{"exists":true,"_sensitive":{"content_base64":"%s"},%s}\n' "$CONTENT" "$METADATA"
`
