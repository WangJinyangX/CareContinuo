FROM golang:1.27.5-alpine3.24@sha256:b06f2e2c1335c73a9a528db388690cf5190e2d93d1352bfe962ddd2cfc21b968 AS gosu
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOENV=off GOWORK=off GOFLAGS=""
RUN apk upgrade --no-cache && apk add --no-cache 'libcrypto3>=3.5.9-r2' 'libssl3>=3.5.9-r2' bash coreutils
WORKDIR /src
ADD --checksum=sha256:2b70da8a5480fafedc16bb1fc91b572f064d03df736cbd91a616af2f1b66ab51 https://codeload.github.com/tianon/gosu/tar.gz/29b939aa5bd4dc588af765b8248f6e39150d2565 /tmp/gosu.tar.gz
ADD --checksum=sha256:4eebe35bfc2842398d325c09167faa597cd4c29f7049ae239b13822d20dfbf88 https://codeload.github.com/tianon/fake-git/tar.gz/aaa875961611764a86a21cf80c250929a7786179 /tmp/fake-git.tar.gz
COPY go.mod go.sum /tmp/locks/
# Keep the upstream release version in the Go build metadata for scanners.
RUN tar -xzf /tmp/gosu.tar.gz --strip-components=1 \
    && cp /tmp/locks/go.* ./ \
    && tar -xOzf /tmp/fake-git.tar.gz fake-git-aaa875961611764a86a21cf80c250929a7786179/fake-git.sh > /usr/local/bin/git \
    && echo '6ffaef5b0b820070c02253fb27bd07f62d1e501e757f71d8b501f1c8e17d828e  /usr/local/bin/git' | sha256sum -c - \
    && chmod 0755 /usr/local/bin/git && mkdir .git \
    && test "$GOENV" = off && test "$GOWORK" = off && test -z "$GOFLAGS" \
    && test "$CGO_ENABLED" = 0 && test "$GOTOOLCHAIN" = local \
    && sha256sum go.mod go.sum > /tmp/gosu-compile-locks.sha256 \
    && FAKEGIT_GO_REVISION=1.20 FAKEGIT_GO_SEMVER=v1.20.0 go build -mod=readonly -trimpath -buildvcs=true -ldflags='-d -w' -o /gosu . \
    && GOPROXY=off GOSUMDB=off FAKEGIT_GO_REVISION=1.20 FAKEGIT_GO_SEMVER=v1.20.0 go list -mod=readonly -trimpath -buildvcs=true -ldflags='-d -w' -deps -f '{{.ImportPath}}' . > /tmp/gosu-compiled-packages.txt \
    && GOPROXY=off GOSUMDB=off go env -json GOVERSION GOOS GOARCH CGO_ENABLED GOTOOLCHAIN GOENV GOWORK GOAMD64 GOFLAGS GOPROXY GOSUMDB > /tmp/gosu-compile-env.json \
    && sha256sum -c /tmp/gosu-compile-locks.sha256 \
    && sha256sum /gosu > /tmp/gosu-compile-binary.sha256 \
    && (status=0; go tool nm -size /gosu > /tmp/gosu-nm.txt 2>/dev/null || status=$?; printf '%s\n' "$status" > /tmp/gosu-nm-status.txt) \
    && go version -m /gosu > /tmp/gosu-build-info \
    && go list -mod=readonly -m -json all > /tmp/gosu-module-graph.json \
    && grep -F v1.20.0 /tmp/gosu-build-info \
    && /gosu nobody id -u

FROM postgres:17.12-alpine@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73
RUN apk upgrade --no-cache \
    && apk add --no-cache 'libcrypto3>=3.5.9-r2' 'libssl3>=3.5.9-r2' 'libxml2>=2.13.9-r5'
COPY --from=gosu /gosu /usr/local/bin/gosu
COPY --from=gosu /src/LICENSE /usr/share/licenses/gosu/LICENSE
