FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS build
# Alpine's maintained Node 24 runtime is a separate package, not a bundled npm
# distribution. Keep the same musl ABI and reverify the complete locked build.
RUN apk upgrade --no-cache && apk add --no-cache 'nodejs=24.24.0-r0' python3 \
    'libcrypto3>=3.5.9-r2' 'libssl3>=3.5.9-r2'
WORKDIR /app
# This exact Linux package-lock layout contains no applicable install lifecycle
# (Darwin-only fsevents is modeled explicitly). Ordinary developer npm entry
# remains; this build consumes exact verified registry archives without using
# the superseded vulnerable bundled npm CLI.
COPY package.json package-lock.json npm-evidence.mjs npm_evidence.py install-npm-locked.py run-locked-task.mjs ./
RUN node /app/npm-evidence.mjs > /app/npm-platform.json \
    && python3 -B install-npm-locked.py --project /app --platform /app/npm-platform.json \
       --work /app/npm-inputs --inventory /app/npm-resolved.json
COPY . ./
RUN node run-locked-task.mjs check && node run-locked-task.mjs build

FROM nginx:1.30.9-alpine@sha256:f4d899d80aace5e118306956588eb256be0a1bcac97058d98e4788cd1c9082d5
RUN apk upgrade --no-cache && apk add --no-cache 'libcrypto3>=3.5.9-r2' 'libssl3>=3.5.9-r2'
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 80
