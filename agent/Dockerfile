FROM python:3.13.18-alpine3.24@sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e AS build
RUN apk upgrade --no-cache && apk add --no-cache 'libcrypto3>=3.5.9-r2' 'libssl3>=3.5.9-r2'
WORKDIR /app
# Remove the superseded bundled pip before any project dependency install.
# Exact uv.lock wheel identities are consumed by the maintained PyPA installer;
# no compiler/package resolution or old uv executable is part of this build.
COPY remove-bundled-pip.py /tmp/remove-bundled-pip.py
RUN python -B /tmp/remove-bundled-pip.py && rm /tmp/remove-bundled-pip.py
COPY pyproject.toml uv.lock install-locked.py native_wheel_evidence.py jiter_maintenance.py pydantic_maintenance.py ./
COPY maintenance/jiter/Cargo.lock maintenance/jiter/maintained.pyproject.toml maintenance/jiter/jiter-0.19.0+jy10.1-cp313-cp313-musllinux_1_2_x86_64.whl ./maintenance/jiter/
COPY maintenance/jiter/SOURCE-INDEX.json maintenance/jiter/NOTICE.txt ./third-party/jiter/
COPY maintenance/jiter/notices ./third-party/jiter/notices
COPY maintenance/pydantic-core/Cargo.lock maintenance/pydantic-core/maintained.pyproject.toml maintenance/pydantic-core/pydantic_core-2.50.5+jy10.1-cp313-cp313-musllinux_1_2_x86_64.whl ./maintenance/pydantic-core/
COPY maintenance/pydantic-core/legal ./third-party/pydantic-core
RUN python -B install-locked.py --group runtime --require-jiter-maintenance --jiter-legal-path /app/third-party/jiter --pydantic-legal-path /app/third-party/pydantic-core --venv /app/.venv \
    --work /app/build-tools --inventory /app/python-installed.json

FROM python:3.13.18-alpine3.24@sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e
WORKDIR /app
RUN apk upgrade --no-cache && apk add --no-cache 'libcrypto3>=3.5.9-r2' 'libssl3>=3.5.9-r2'
COPY remove-bundled-pip.py /tmp/remove-bundled-pip.py
RUN python -B /tmp/remove-bundled-pip.py && rm /tmp/remove-bundled-pip.py
COPY --from=build /app/.venv ./.venv
COPY --from=build /app/third-party/jiter ./third-party/jiter
COPY --from=build /app/third-party/pydantic-core ./third-party/pydantic-core
COPY app ./app
USER 65534:65534
EXPOSE 8000
CMD [".venv/bin/uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
