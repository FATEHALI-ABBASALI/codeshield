FROM python:3.12.8-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    SEMGREP_SEND_METRICS=off \
    SEMGREP_ENABLE_VERSION_CHECK=0

# Install Node.js (for offline ESLint security analysis) and curl/tar to fetch pinned Gitleaks binary
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl tar nodejs npm \
    && rm -rf /var/lib/apt/lists/*

# Install pinned Gitleaks binary (deterministic secret pattern matching only, never verifies externally)
ARG GITLEAKS_VERSION=8.21.2
RUN curl -fsSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" -o /tmp/gitleaks.tar.gz \
    && tar -xzf /tmp/gitleaks.tar.gz -C /usr/local/bin gitleaks \
    && chmod 0755 /usr/local/bin/gitleaks \
    && rm -f /tmp/gitleaks.tar.gz

# Install ESLint + eslint-plugin-security globally in /opt/eslint (offline)
RUN mkdir -p /opt/eslint \
    && cd /opt/eslint \
    && npm init -y > /dev/null \
    && npm install --no-audit --no-fund eslint@9.17.0 eslint-plugin-security@3.0.1 \
    && chmod -R a+rX /opt/eslint

# Create unprivileged scanner user
RUN addgroup --system --gid 10001 scanner \
    && adduser --system --uid 10001 --ingroup scanner --home /tmp/scanner_home scanner \
    && mkdir -p /app /inbox /outbox /work \
    && chown -R scanner:scanner /app /outbox /work \
    && chown 10002:10002 /inbox \
    && chmod 0755 /inbox

WORKDIR /app

COPY scanner/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir --default-timeout=120 --retries=5 -r /app/requirements.txt

COPY --chown=scanner:scanner scanner/ /app/scanner/

# Validate every bundled tool and rule pack at build time (offline)
RUN HOME=/tmp/build_check_home python -m scanner.self_check && rm -rf /tmp/build_check_home

# Restrict permissions so scanner cannot mutate its own code/rules
RUN chmod -R a-w /app

USER 10001:10001

CMD ["python", "-m", "scanner.main"]
