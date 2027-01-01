#!/bin/sh
set -eu
. /usr/local/bin/module-materials.sh
umask 022
mkdir -p /opt/scanner/bin /opt/scanner/provenance /work/source
cd /work
# Official release metadata and exact SHA-256, not an untrusted replacement distribution.
curl --fail --location --proto '=https' --proto-redir '=https' --retry 3 --silent --show-error \
    https://go.dev/dl/go1.27.5.linux-amd64.tar.gz -o go.tar.gz
[ "$(wc -c < go.tar.gz)" = '70771336' ]
printf '%s  %s\n' '174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91' go.tar.gz | sha256sum -c -
tar -xzf go.tar.gz -C /opt
/opt/go/bin/go version | grep -Fx 'go version go1.27.5 linux/amd64'
# Go's public checksum database authenticates the immutable official release module and go.mod.
go mod download -json github.com/aquasecurity/trivy@v0.77.0 > /work/official-module.json
grep -F '"Sum": "h1:B3EW+sy125g++U1Qp6L4WUd1Yw4JKMM1KI7hQxH+oIA="' /work/official-module.json
grep -F '"GoModSum": "h1:5WMgMqgGT+eOqlX8euvJPYlBSaQFIHw+6FxlSlLfJV4="' /work/official-module.json
cp /work/official-module.json /opt/scanner/provenance/official-module.json
out=/opt/scanner/provenance
# Recompute the Go module canonical h1 of the actual cached ZIP and materialize exactly those bytes.
# Never trust a possibly altered extracted Go cache directory merely because metadata reports a checksum.
zip="$GOMODCACHE/cache/download/github.com/aquasecurity/trivy/@v/v0.77.0.zip"
GO111MODULE=off go vet /usr/local/bin/verify-module.go
GO111MODULE=off go run /usr/local/bin/verify-module.go "$zip" /work/source > "$out/source-archive.json"
printf '%s  %s\n' '530e378bcaf0b598f107d39c5b0bbf76f4316617b45964d7f6f9bdab8c1b9d52' /work/source/go.mod \
    'c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4' /work/source/LICENSE | sha256sum -c -
cd /work/source
cp go.mod "$out/original-go.mod"
cp go.sum "$out/original-go.sum"
cp LICENSE "$out/LICENSE"
# Remove only the unused indirect OpenPGP descriptor. The immutable original
# upstream manifest is retained above. The actual R2 alternate-modfile graph
# (two original raw CI reports and its independent review) proved that removing
# this single requirement affects no linked code in the previously independent
# public same-source trial. CareContinuo still verifies its own actual graph,
# compiler and test packages, and all raw advisory observations.
go mod edit -droprequire=golang.org/x/crypto/openpgp
# Official fixed versions verified against the current upstream public module service and checksum database.
# Keep the etcd stable maintenance line aligned; do not substitute a different major protocol.
go get golang.org/x/net@v0.64.0 \
    github.com/docker/distribution@v2.8.4-0.20260923142519-db037680f2ac+incompatible \
    github.com/yuin/goldmark@v1.7.17 \
    go.etcd.io/etcd/api/v3@v3.7.5 go.etcd.io/etcd/client/pkg/v3@v3.7.5 \
    go.etcd.io/etcd/client/v3@v3.7.5 go.etcd.io/etcd/pkg/v3@v3.7.5 go.etcd.io/etcd/server/v3@v3.7.5 \
    go.opentelemetry.io/otel/sdk/log@v1.48.0 \
    go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploggrpc@v0.24.0 \
    go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp@v0.24.0 \
    go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc@v1.48.0 \
    go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp@v1.48.0 \
    go.opentelemetry.io/otel/exporters/otlp/otlptrace@v1.48.0 \
    go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc@v1.48.0 \
    go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp@v1.48.0
go mod graph > "$out/module-graph.txt"
# First run the actual compiler/test tool in the ordinary Go dependency workflow.
# The later exhaustive advisory materialization is retained, but never called a compiled dependency.
go list -mod=readonly -deps ./cmd/trivy/ > "$out/compiled-packages.txt"
go list -mod=readonly -deps -json ./cmd/trivy/ > "$out/compiled-packages.json"
# Export the actual package/module graph (including test-only dependencies) before running the tests.
go list -mod=readonly -deps -test -json ./pkg/version/... > "$out/test-packages.json"
go test -p 2 -mod=readonly -count=1 -json ./pkg/version/... > "$out/test-results.jsonl"
go vet -mod=readonly ./pkg/version/...
go mod verify
go build -p 2 -mod=readonly -trimpath -buildvcs=false \
    -ldflags '-s -w -extldflags "-static" -X github.com/aquasecurity/trivy/pkg/version/app.ver=0.77.0' \
    -o /opt/scanner/bin/trivy ./cmd/trivy/
go mod verify
# Public file coordinates present at the end of the actual compilation/testing, before the
# exhaustive audit deliberately fetches the additional selected materials. Cached presence
# is distinguished from actual compiled/test package participation; never suppress any advisory.
go list -mod=readonly -m -json all > "$out/selected-modules.json"
if grep -F 'golang.org/x/crypto/openpgp' go.mod "$out/module-graph.txt" "$out/compiled-packages.txt" "$out/test-packages.json" "$out/selected-modules.json"; then
    echo 'Unused removed indirect OpenPGP module is still in actual tool inputs' >&2; exit 1
fi
(cd "$GOMODCACHE/cache/download" && find . -type f -name '*.zip' -print) > "$out/actual-module-zips.txt"
[ -s "$out/actual-module-zips.txt" ]
LC_ALL=C sort -o "$out/actual-module-zips.txt" "$out/actual-module-zips.txt"
module_materials "$GOMODCACHE" > "$out/actual-module-materials.txt"
# The exhaustive audit must not populate the compiler cache, including on repeat builds.
# Reuse the immutable verified download bytes by hard-linking the existing download cache
# in a distinct directory on the same BuildKit cache mount. New audit-only ZIPs and the
# extracted modules live exclusively there; no module cache is an exported image layer.
case "$GOMODCACHE" in /mods/actual-*) ;; *) echo 'unexpected actual module-cache boundary' >&2; exit 1;; esac
audit_cache=$(mktemp -d /mods/audit-v2.XXXXXXXX)
cleanup_audit() { case "$audit_cache" in /mods/audit-v2.*) rm -rf -- "$audit_cache";; *) exit 1;; esac; }
trap cleanup_audit EXIT HUP INT TERM
mkdir -p "$audit_cache/cache"
cp -al "$GOMODCACHE/cache/download" "$audit_cache/cache/download"
GOMODCACHE="$audit_cache" go mod download -json all > "$out/module-downloads.json"
GOMODCACHE="$audit_cache" go mod verify
module_materials "$audit_cache" > "$out/audit-module-materials.txt"
cp /opt/go/src/vendor/modules.txt "$out/go-stdlib-vendors.txt"
cp /opt/go/src/cmd/vendor/modules.txt "$out/go-tool-vendors.txt"
go mod verify
(cd "$GOMODCACHE/cache/download" && find . -type f -name '*.zip' -print) > "$out/actual-module-zips-after-audit.txt"
[ -s "$out/actual-module-zips-after-audit.txt" ]
LC_ALL=C sort -o "$out/actual-module-zips-after-audit.txt" "$out/actual-module-zips-after-audit.txt"
cmp "$out/actual-module-zips.txt" "$out/actual-module-zips-after-audit.txt"
module_materials "$GOMODCACHE" > "$out/actual-module-materials-after-audit.txt"
cmp "$out/actual-module-materials.txt" "$out/actual-module-materials-after-audit.txt"
cleanup_audit
trap - EXIT HUP INT TERM
cp go.mod go.sum "$out/"
go version -m /opt/scanner/bin/trivy > "$out/build-info.txt"
/opt/scanner/bin/trivy --version > "$out/version.txt"
grep -Fx 'Version: 0.77.0' "$out/version.txt"
sha256sum /opt/scanner/bin/trivy > "$out/binary.sha256"
for command in image fs sbom; do /opt/scanner/bin/trivy "$command" --help > "$out/cli-$command.txt"; done
for option in --input --offline-scan --list-all-pkgs --download-db-only --download-java-db-only --skip-db-update --skip-java-db-update --pkg-types --scanners; do grep -F -- "$option" "$out/cli-image.txt" >/dev/null; done
for option in --offline-scan --scanners --list-all-pkgs --skip-db-update --skip-java-db-update; do grep -F -- "$option" "$out/cli-fs.txt" >/dev/null; done
for option in --offline-scan --scanners --pkg-types; do grep -F -- "$option" "$out/cli-sbom.txt" >/dev/null; done
grep -F 'go1.27.5' "$out/build-info.txt"
grep -F 'golang.org/x/net' "$out/build-info.txt" | grep -F 'v0.64.0' | grep -F 'h1:53ifrhEzp+ONK30skBCpjs0ucZyn/eIpWUhqQQjrFNM='
# Record input identity independently from build-cache contents; the compiled module set is scanned, not a cache pretending to be runtime.
cat > "$out/source-identity.txt" <<'EOF'
upstream=v0.77.0
source_commit=4443afacf0ed5869ea54462418ba06d9aaecdc0d
module_sum=h1:B3EW+sy125g++U1Qp6L4WUd1Yw4JKMM1KI7hQxH+oIA=
module_go_mod_sum=h1:5WMgMqgGT+eOqlX8euvJPYlBSaQFIHw+6FxlSlLfJV4=
go_archive_sha256=174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91
x_net_selected=v0.64.0
x_net_sum=h1:53ifrhEzp+ONK30skBCpjs0ucZyn/eIpWUhqQQjrFNM=
license=Apache-2.0
kind=local-maintenance-build-not-upstream-binary
EOF
