#!/bin/sh
# Run only the local test fixture in a new directory with isolated CLI config.
set -eu
cli=${1:-terraform}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/plugins"
go build -o "$work/plugins/terraform-provider-shell" .
cp tests/local/main.tf "$work"
cd "$work"
export TF_CLI_CONFIG_FILE="$work/dev.tfrc" CHECKPOINT_DISABLE=1 TF_INPUT=0
printf 'provider_installation { dev_overrides { "aszeszo/shell" = "%s" } }\n' "$work/plugins" > "$TF_CLI_CONFIG_FILE"
export TF_VAR_secret="ephemeral-test-$(date +%s)-$$"
export TF_LOG=DEBUG TF_LOG_PATH="$work/provider.log"
apply() {
  "$cli" apply -auto-approve -no-color > apply.log
}
clean_plan() {
  "$cli" plan -no-color -detailed-exitcode > plan.log || { cat plan.log; exit 1; }
}
"$cli" plan -out=saved.tfplan -no-color > plan.log
"$cli" show -json saved.tfplan > saved.json
if grep -Fq "$TF_VAR_secret" saved.json; then exit 1; fi
apply
test "$(cat managed/current)" = hello
test "$(cat managed/secret)" = "$TF_VAR_secret"
jq -e '.outputs.numbers.value == {"n":"100","zero":"0"} and (.outputs.entries.value | index("a\"b") != null)' terraform.tfstate
jq -e '.resources[] | select(.type=="shell_sensitive_file") | .instances[0].attributes | .content_wo == null and .content_sha256 == null and .content_md5 == null' terraform.tfstate
clean_plan
if grep -Fq "$TF_VAR_secret" terraform.tfstate provider.log || grep -Fq withheld-output provider.log; then exit 1; fi
# Even an equivalent local target prefix must change the stored identity.
cp main.tf original.txt
sed '/shell = "\/bin\/sh"/a\
      command = ["/usr/bin/env"]
' original.txt > main.tf
if "$cli" plan -no-color > target.log 2>&1; then exit 1; fi
grep -q 'target identity changed' target.log
mv original.txt main.tf
for flag in fail malformed; do
  touch "managed/$flag"
  if "$cli" plan -no-color >failure.log 2>&1; then exit 1; fi
  grep -q 'Script read failed' failure.log
  if grep -Fq withheld-error failure.log; then exit 1; fi
  rm "managed/$flag"
done
printf changed > managed/marker
printf changed > managed/current
"$cli" plan -refresh-only -no-color >refresh.log
test "$(cat managed/marker)" = changed
apply
test "$(cat managed/marker)" = desired
test "$(cat managed/current)" = hello
clean_plan
old=$(jq -r '.resources[]|select(.name=="marker")|.instances[0].attributes.id' terraform.tfstate)
export TF_VAR_revision=2 TF_VAR_secret="rotated-$TF_VAR_secret"
apply
test "$(cat managed/secret)" = "$TF_VAR_secret"
test "$old" != "$(jq -r '.resources[]|select(.name=="marker")|.instances[0].attributes.id' terraform.tfstate)"
clean_plan
"$cli" destroy -auto-approve -no-color >destroy.log
test ! -e managed
echo "$cli local lifecycle passed"
