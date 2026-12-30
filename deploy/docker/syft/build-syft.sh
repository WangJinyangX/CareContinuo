#!/bin/sh
# This is a disclosed local maintenance build of exact upstream Syft 1.58.0.
# Keep the original independent nested-Java inventory tool and repair its
# known retained Go dependencies and actual selected audit inputs rather
# than removing the Java inventory or full advisory audit gate.
set -eu
umask 022
mkdir -p /work/source /opt/syft/bin /opt/syft/provenance
out=/opt/syft/provenance
cd /work
[ "$(go version)" = 'go version go1.27.5 linux/amd64' ]
go mod download -json github.com/anchore/syft@v1.58.0 > "$out/official-source.json"
grep -F '"Sum": "h1:5kkSfVrbJLKl0KjjgPnGNVFN7JLdXM//ACTHuzucBjk="' "$out/official-source.json"
grep -F '"GoModSum": "h1:Bi5FpE6I8lK0y9cGumURI/VHKlPM20pDrh2YuEmG9nA="' "$out/official-source.json"
grep -F '"Hash": "0849d9ac0695f61ecbfa508ae7371db90d35ddea"' "$out/official-source.json"
zip="$GOMODCACHE/cache/download/github.com/anchore/syft/@v/v1.58.0.zip"
printf '%s  %s\n' 'c3381446761f7b150bc2ed969f6d6cecd996b3eb82a6be77e6f3b37ac2a94c05' "$zip" | sha256sum -c -
unzip -q "$zip" -d /work/source
cd /work/source/github.com/anchore/syft@v1.58.0
printf '%s  %s\n' '8694269398ffcddd2aa23d954fe26482a31ba99fb6b1996ba56422a96f7fdbbe' go.mod \
    '247e5558217835710dec907268f1451e85e36d996a8e852031d8f3ed7bd1b913' go.sum \
    'c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4' LICENSE | sha256sum -c -
go mod edit -json > "$out/original-go-mod.json"
cp go.mod "$out/original-go.mod"
cp go.sum "$out/original-go.sum"
cp LICENSE "$out/LICENSE"
# The official v0.64.0 x/net release fixes the two measured v0.63.0
# advisories and itself requires the official v0.60.0 x/crypto release.
go get golang.org/x/net@v0.64.0
# The eleven separately reviewed official fixed versions address real
# original post-audit source findings. Go itself resolves MVS; keep every
# original full query, actual compiled/tested/linked role and audit source.
pins=/usr/local/share/carecontinuo-syft-maintenance-v2.tsv
printf '%s  %s\n' 'c6a17deb4eedbf15b7b8e9224f829b04c24d5f173c9f7414d4ea09873505ebbe' "$pins" | sha256sum -c -
tab=$(printf '\t')
set --
while IFS="$tab" read -r module version sum modsum zipsha modsha infosha; do
    [ -n "$module" ] && [ -n "$version" ] && [ -n "$sum" ] && [ -n "$modsum" ] && [ -n "$zipsha" ] && [ -n "$modsha" ] && [ -n "$infosha" ]
    set -- "$@" "$module@$version"
done < "$pins"
[ "$#" = 11 ]
go get "$@"
# Do not download audit-only archives to the compiler cache just to verify
# them. Verify any candidate ZIP actually present before testing, and every
# candidate ZIP in the existing separate exhaustive post-build audit.
verify_maintenance_inputs() {
    cache=$1
    phase=$2
    while IFS="$tab" read -r module version sum modsum zipsha modsha infosha; do
        [ "$(GOMODCACHE="$cache" go list -mod=readonly -m -f '{{.Path}} {{.Version}}' "$module")" = "$module $version" ]
        base="$cache/cache/download/$module/@v/$version"
        printf '%s  %s\n' "$modsha" "$base.mod" | sha256sum -c -
        grep -Fx -- "$module $version/go.mod $modsum" go.sum
        if [ -f "$base.info" ] || [ "$phase" = all ]; then
            printf '%s  %s\n' "$infosha" "$base.info" | sha256sum -c -
        fi
        if [ -f "$base.zip" ] || [ "$phase" = all ]; then
            printf '%s  %s\n' "$zipsha" "$base.zip" | sha256sum -c -
            grep -Fx -- "$module $version $sum" go.sum
        fi
    done < "$pins"
}
go mod edit -json > "$out/patched-go-mod.json"
go mod download -json golang.org/x/net@v0.64.0 > "$out/xnet-source.json"
grep -F '"Sum": "h1:53ifrhEzp+ONK30skBCpjs0ucZyn/eIpWUhqQQjrFNM="' "$out/xnet-source.json"
grep -F '"GoModSum": "h1:gOcQcV4PHo2QhD63hJ2d6hB5KrznRWNqYXmFsfIVSWc="' "$out/xnet-source.json"
printf '%s  %s\n' 'd6118fb0b4e314f520d73c7e3eed71f5442cdeeb49e6ef141b8826f95d5080d7' "$GOMODCACHE/cache/download/golang.org/x/net/@v/v0.64.0.zip" | sha256sum -c -
go mod graph > "$out/module-graph.txt"
tags='containers_image_openpgp,exclude_graphdriver_btrfs'
template='{{.ImportPath}}{{with .Module}}{{"\t"}}{{.Path}}{{"\t"}}{{.Version}}{{end}}'
go list -mod=readonly -tags "$tags" -deps -f "$template" ./cmd/syft/ > "$out/compiled-packages.txt"
go list -mod=readonly -tags "$tags" -deps -test -f "$template" ./syft/pkg/cataloger/java > "$out/test-packages.txt"
verify_maintenance_inputs "$GOMODCACHE" present
# Actual upstream Java metadata milestones, followed in application CI by
# the original independent packaged production-JAR inventory and SBOM scan.
go test -p 2 -mod=readonly -tags "$tags" ./syft/pkg/cataloger/java \
    -run '^(TestExtractInfoFromJavaArchiveFilename|TestParseJavaPomProperties|TestParseJavaManifest|Test_packageURL|Test_groupIDFromJavaMetadata)$' -v > "$out/test-result.txt" 2>&1
cat "$out/test-result.txt"
for test_name in TestExtractInfoFromJavaArchiveFilename TestParseJavaPomProperties TestParseJavaManifest Test_packageURL Test_groupIDFromJavaMetadata; do
    grep -F -- "--- PASS: $test_name (" "$out/test-result.txt"
done
go mod verify
go build -p 2 -mod=readonly -tags "$tags" -trimpath -buildvcs=false \
    -ldflags '-s -w -extldflags -static -X main.version=1.58.0-carecontinuo.2 -X main.gitCommit=0849d9ac0695f61ecbfa508ae7371db90d35ddea -X main.gitDescription=maintenance-build' \
    -o /opt/syft/bin/syft ./cmd/syft/
go mod verify
# The actual compiler/test dependency cache is measured before independent
# metadata/advisory verification. Exhaustive publisher verification must
# not populate the actual compiler cache with unused source distributions.
go list -mod=readonly -m -json all > "$out/selected-modules.json"
materials() {
    (cd "$1/cache/download" && find . -type f -path '*/@v/*'         \( -name '*.mod' -o -name '*.info' -o -name '*.zip' \) | LC_ALL=C sort |
        while IFS= read -r entry; do sha256sum "$entry"; done)
}
(cd "$GOMODCACHE/cache/download" && find . -type f -name '*.zip' | LC_ALL=C sort) > "$out/actual-module-zips.txt"
materials "$GOMODCACHE" > "$out/actual-module-materials.txt"
[ "$GOMODCACHE" = /work/mod ]
audit_cache=$(mktemp -d /work/audit-v2.XXXXXXXX)
cleanup_audit() { case "$audit_cache" in /work/audit-v2.*) rm -rf -- "$audit_cache";; *) echo 'unexpected audit path' >&2; exit 1;; esac; }
trap cleanup_audit EXIT HUP INT TERM
mkdir -p "$audit_cache/cache"
cp -al "$GOMODCACHE/cache/download" "$audit_cache/cache/download"
GOMODCACHE="$audit_cache" go mod download -json all > "$out/module-downloads.json"
GOMODCACHE="$audit_cache" go mod verify
verify_maintenance_inputs "$audit_cache" all
materials "$audit_cache" > "$out/audit-module-materials.txt"
materials "$GOMODCACHE" > "$out/actual-module-materials-after-audit.txt"
cmp "$out/actual-module-materials.txt" "$out/actual-module-materials-after-audit.txt"
# The selected graph and actual build use the same maintained declaration;
# only the original exhaustive Go checksum completion may add go.sum rows.
go mod edit -json | cmp - "$out/patched-go-mod.json"
cleanup_audit
trap - EXIT HUP INT TERM
cp go.mod go.sum "$out/"
go version -m /opt/syft/bin/syft > "$out/build-info.txt"
sha256sum /opt/syft/bin/syft > "$out/binary.sha256"
grep -F 'go1.27.5' "$out/build-info.txt"
grep -F 'golang.org/x/net' "$out/build-info.txt" | grep -F 'v0.64.0' | grep -F 'h1:53ifrhEzp+ONK30skBCpjs0ucZyn/eIpWUhqQQjrFNM='
/opt/syft/bin/syft version > "$out/version.txt"
grep -F '1.58.0-carecontinuo.2' "$out/version.txt"
