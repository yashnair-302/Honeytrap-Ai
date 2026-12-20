# The platform, the Lambda functions and the server on AWS all use this image.
# Decoys run as restricted Node.js processes inside it (TWIN_RUNTIME=process) or
# on Fargate, so the container never needs access to a Docker socket.

FROM node:24-bookworm-slim AS build
WORKDIR /app
COPY package.json package-lock.json ./
COPY engine/package.json engine/
COPY frontend/package.json frontend/
COPY honeyshop/package.json honeyshop/
RUN npm ci --no-audit --no-fund
COPY engine engine
COPY frontend frontend
COPY honeyshop honeyshop
RUN NEXT_TELEMETRY_DISABLED=1 npm run build
# Only what runs: the engine's and the sample website's packages, and ESLint for the scanner.
RUN npm ci --omit=dev --workspace engine --workspace honeyshop --no-audit --no-fund \
 && npm install --no-save --no-audit --no-fund --workspaces=false eslint@10 eslint-plugin-security@4 \
 && rm -rf frontend/src frontend/node_modules node_modules/frontend node_modules/.cache

# The Docker command line only, for servers that let live decoys use the host's Docker (LIVE_DECOYS=docker).
FROM docker:27-cli AS docker-cli

FROM python:3.13-slim-bookworm
COPY --from=docker-cli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=docker-cli /usr/local/libexec/docker/cli-plugins/docker-buildx /usr/local/libexec/docker/cli-plugins/docker-buildx
COPY --from=build /usr/local/bin/node /usr/local/bin/node
COPY --from=build /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm && useradd --create-home --uid 10001 honeytrap
WORKDIR /app
COPY backend/requirements.txt backend/requirements-aws.txt backend/
RUN python -m venv .venv && .venv/bin/pip install --no-cache-dir -q -r backend/requirements.txt -r backend/requirements-aws.txt
COPY --from=build /app/node_modules node_modules
COPY --from=build /app/honeyshop honeyshop
COPY --from=build /app/frontend/dist frontend/dist
COPY . .
RUN mkdir -p .honeytrap generated-twins && chown -R honeytrap:honeytrap .honeytrap generated-twins && .venv/bin/python -m compileall -q agents backend cloud
USER honeytrap
ENV APP_ENV=docker BACKEND_HOST=0.0.0.0 BIND_HOST=0.0.0.0 TWIN_RUNTIME=process LOCAL_SIGN_IN=no PYTHONUTF8=1 PYTHONDONTWRITEBYTECODE=1
EXPOSE 5000 5100 5200
CMD [".venv/bin/python", "-m", "backend"]
