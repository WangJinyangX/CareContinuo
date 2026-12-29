FROM python:3.13.18-alpine3.24@sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e AS build
WORKDIR /app
RUN pip install --no-cache-dir uv==0.13.4
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev \
    && .venv/bin/python -c "import importlib.metadata as m,json; print(json.dumps([{'name':x.metadata['Name'],'version':x.version,'license':x.metadata.get('License-Expression') or x.metadata.get('License')} for x in m.distributions()]))" > /app/python-installed.json

FROM python:3.13.18-alpine3.24@sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e
WORKDIR /app
RUN apk upgrade --no-cache && apk add --no-cache 'libcrypto3>=3.5.9-r2' 'libssl3>=3.5.9-r2' && python -m pip uninstall --yes pip
COPY --from=build /app/.venv ./.venv
COPY app ./app
USER 65534:65534
EXPOSE 8000
CMD [".venv/bin/uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
