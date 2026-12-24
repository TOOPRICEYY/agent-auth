# The sandbox machine: a throwaway Linux box on which every part of agent-auth
# runs for real except the Apple hardware. See sandbox/README.md.
#
#   docker build -f sandbox/Dockerfile -t agent-auth-sandbox .
#   docker run --rm -v "$PWD/sandbox/out:/out" agent-auth-sandbox
#
# Base images are named by digest-free tags on purpose: this image is rebuilt
# per run and never shipped. Pulled through Google's Docker Hub mirror, which
# does not rate-limit anonymous pulls. Node comes from its official image.
FROM mirror.gcr.io/library/node:22-bookworm-slim AS node

FROM mirror.gcr.io/library/ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive \
    PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers \
    PIP_DISABLE_PIP_VERSION_CHECK=1
# Behind a TLS-inspecting proxy (some corporate and cloud networks), pass its CA:
#   docker build --build-arg EXTRA_CA_CERT="$(cat proxy-ca.pem)" ...
# It joins the system store, and pip and Node are pointed at that store.
ARG EXTRA_CA_CERT=""
ENV PIP_CERT=/etc/ssl/certs/ca-certificates.crt NODE_EXTRA_CA_CERTS=/etc/ssl/certs/ca-certificates.crt
RUN if [ -n "$EXTRA_CA_CERT" ]; then mkdir -p /usr/local/share/ca-certificates && \
      printf '%s\n' "$EXTRA_CA_CERT" > /usr/local/share/ca-certificates/build-proxy.crt; fi
RUN apt-get update && apt-get install -y --no-install-recommends \
      python3 python3-venv python3-dev ca-certificates curl sudo procps gnupg build-essential \
    && rm -rf /var/lib/apt/lists/*
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -s /usr/local/lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm

# Google Chrome where Google builds it (x86-64), installed root-owned as a real
# machine would have it: the broker's account may run it. On arm64 (an Apple
# silicon Mac running Docker) there is none, and the broker downloads its own
# Chromium on first use, which is the other path the product takes.
RUN if [ "$(dpkg --print-architecture)" = "amd64" ]; then \
      curl -fsSL https://dl.google.com/linux/linux_signing_key.pub | gpg --dearmor -o /usr/share/keyrings/google.gpg && \
      echo "deb [arch=amd64 signed-by=/usr/share/keyrings/google.gpg] https://dl.google.com/linux/chrome/deb/ stable main" \
        > /etc/apt/sources.list.d/google-chrome.list && \
      apt-get update && apt-get install -y --no-install-recommends google-chrome-stable && rm -rf /var/lib/apt/lists/*; \
    fi

WORKDIR /src
# The test runner's own environment (not the product's: the installer builds that, as it would on any machine).
COPY requirements.lock pyproject.toml ./
RUN python3 -m venv /opt/sandbox-venv && /opt/sandbox-venv/bin/pip install --require-hashes -r requirements.lock \
    && /opt/sandbox-venv/bin/python -m playwright install --with-deps chromium

# The phone app's dependencies, for the virtual phone.
COPY apps/mobile/package.json apps/mobile/package-lock.json apps/mobile/
RUN cd apps/mobile && npm ci --no-audit --no-fund

COPY . .
# Only what others can write is changed: chmod -R would copy every file of the layers below into this one.
RUN /opt/sandbox-venv/bin/pip install --no-deps -e . -e services/relay \
    && cd apps/mobile && node sandbox/build.mjs \
    && find /opt /src -perm /022 ! -type l -exec chmod go-w {} +

ENV AGENT_AUTH_SANDBOX=1 SANDBOX_OUT=/out PATH=/opt/sandbox-venv/bin:$PATH
ENTRYPOINT ["/src/sandbox/entrypoint.sh"]
