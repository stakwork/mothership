#!/bin/sh
# Is this copy what its README says it is?
set -eu
cd "$(dirname "$0")"
said() { sed -n "s#^| \`$1\`.*\`\([0-9a-f]\{40,64\}\)\` |\$#\1#p" README.md; }
same() { [ "$2" = "$3" ] || { echo "$1 is $3, and README.md says $2" >&2; exit 1; }; }
same go "$(said go/)" "$(git rev-parse HEAD:./go)"
[ -z "$(git status --porcelain -- .)" ] || { echo "changes here that are not committed" >&2; exit 1; }
tgz=stakwork-baklava-0.1.0.tgz
same "$tgz" "$(said "$tgz")" "$( (sha256sum "$tgz" 2>/dev/null || shasum -a 256 "$tgz") | cut -d' ' -f1)"
echo "third_party/baklava is as its README says"
