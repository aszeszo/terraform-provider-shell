// SPDX-License-Identifier: MPL-2.0
package shell

const linkMetadata = `
_tfsh_metadata "$LINK"
# Preserve trailing newlines in the target by encoding readlink's entire output.
encoded=$(readlink "$LINK" | base64)
[ -n "$encoded" ] || exit 1
exists=false
if [ -e "$LINK" ]; then exists=true; fi
printf '{"exists":true,"target_base64":"%s","target_exists":%s,%s}\n' \
  "$(printf '%s' "$encoded" | tr -d '\r\n')" "$exists" "$METADATA"
`

const DefaultSymlinkScript = "set -eu\n" + ShellHelpers + `
LINK="$SHELL_VAR_path"
case "$SHELL_ACTION" in
  create|update)
    umask 077
    _tfsh_parent "$LINK"
    if [ -L "$LINK" ]; then
      rm -f -- "$LINK"
    elif [ -e "$LINK" ]; then
      [ "$SHELL_VAR_replace_existing" = true ] && [ -f "$LINK" ] || exit 1
      rm -f -- "$LINK"
    fi
    ln -s -- "$SHELL_VAR_target" "$LINK"
    _tfsh_owner_change "$LINK" -h
    ;;
  read)
    _tfsh_guard "$LINK" link
    [ -L "$LINK" ] || exit 0
` + linkMetadata + `
    ;;
  delete)
    _tfsh_guard "$LINK" link
    if [ -L "$LINK" ]; then rm -f -- "$LINK"; fi
    ;;
esac
`

const DefaultSymlinkReadScript = "set -eu\n" + ShellHelpers + `
LINK="$SHELL_VAR_path"
_tfsh_guard "$LINK" link
if [ ! -L "$LINK" ]; then
  echo '{"exists":false}'
  exit 0
fi
` + linkMetadata
