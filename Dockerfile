# syntax=docker/dockerfile:1
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    REWB_STATE_DIR=/var/lib/tool-graph/state \
    REWB_VENDOR_DIR=/opt/tool-graph/vendor

WORKDIR /app

# Create dedicated non-root user and persistent state/vendor directories
RUN useradd --create-home --shell /usr/sbin/nologin --uid 10001 rewb \
    && mkdir -p /var/lib/tool-graph/state /opt/tool-graph/vendor /samples \
    && chown -R rewb:rewb /app /var/lib/tool-graph /opt/tool-graph

# Copy project metadata & source, then install native/crypto/office/fast extras
COPY --chown=rewb:rewb pyproject.toml setup.py tool_manifest.json README.md LICENSE rewb_config.toml latency_ledger.jsonl ./
COPY --chown=rewb:rewb src/ ./src/
COPY --chown=rewb:rewb *.py ./
COPY --chown=rewb:rewb plugins/ ./plugins/
COPY --chown=rewb:rewb rules/ ./rules/
COPY --chown=rewb:rewb integrations/ ./integrations/
COPY --chown=rewb:rewb promote/ ./promote/
COPY --chown=rewb:rewb ghidra_scripts/ ./ghidra_scripts/

RUN pip install --no-cache-dir ".[native,crypto,office,fast]" && tool-graph doctor --json

USER rewb

ARG INSTALL_TOOLS=0
RUN if [ "$INSTALL_TOOLS" = "1" ]; then tool-graph setup-tools; fi

EXPOSE 8765

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["python", "-c", "import http.client, os, sys; tok = os.environ.get('REWB_DAEMON_TOKEN', ''); c = http.client.HTTPConnection('127.0.0.1', 8765, timeout=3); c.request('GET', '/health', headers={'Authorization': f'Bearer {tok}'} if tok else {}); r = c.getresponse(); sys.exit(0 if (r.status == 200 or (r.status == 401 and not tok)) else 1)"]

ENTRYPOINT ["python", "-m", "toolgraph_sec.servers.granian_server"]
CMD ["--host", "127.0.0.1", "--port", "8765", "--workers", "2"]
