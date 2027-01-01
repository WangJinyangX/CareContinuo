FROM golang:1.27.5-alpine3.24@sha256:b06f2e2c1335c73a9a528db388690cf5190e2d93d1352bfe962ddd2cfc21b968 AS build
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org GOMODCACHE=/work/mod GOCACHE=/work/build-cache
RUN apk upgrade --no-cache && apk add --no-cache 'libcrypto3>=3.5.9-r2' 'libssl3>=3.5.9-r2' unzip ca-certificates
COPY build-syft.sh /usr/local/bin/build-syft.sh
COPY maintenance-inputs-v2.tsv /usr/local/share/carecontinuo-syft-maintenance-v2.tsv
COPY maintenance-package-closure-v2.go.mod /usr/local/share/maintenance-package-closure-v2.go.mod
COPY maintenance-package-closure-v2.go.sum /usr/local/share/maintenance-package-closure-v2.go.sum
RUN sh /usr/local/bin/build-syft.sh

FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
RUN apk upgrade --no-cache && apk add --no-cache 'libcrypto3>=3.5.9-r2' 'libssl3>=3.5.9-r2' ca-certificates
COPY --from=build /opt/syft/bin/syft /syft
COPY --from=build /opt/syft/provenance/LICENSE /usr/share/licenses/syft/LICENSE
WORKDIR /tmp
ENTRYPOINT ["/syft"]
