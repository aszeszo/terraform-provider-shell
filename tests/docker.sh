#!/bin/sh
# Use a dedicated test daemon. Only the two containers created here are stopped.
set -eu
label="tf-shell-$(date +%s)-$$"
launch() {
  docker run --rm --network none --read-only --cap-drop ALL \
    --hostname "$1" --name "$label-$1" --label "shell-test=$label" \
    -d alpine:3.23 sleep 300
}
older=$(launch z)
trap 'docker stop --time 1 "$older" >/dev/null' EXIT
# The list API reports creation times in whole seconds.
sleep 2
newer=$(launch a)
trap 'docker stop --time 1 "$older" "$newer" >/dev/null' EXIT
SHELL_TEST_CONTAINER="$older" SHELL_TEST_LABEL="$label" go test -count=1 -run '^TestLiveTransports$' ./shell
