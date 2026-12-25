# mcp-guard: policy proxy for MCP servers.
# Build:  docker build -t mcp-guard:0.2.0 .
# Run:    docker run --rm -p 8790:8790 -v $PWD/guard.yaml:/etc/mcp-guard/guard.yaml:ro \
#           -v mcp-guard-audit:/var/lib/mcp-guard mcp-guard:0.2.0
FROM python:3.12-slim AS build
WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir build==1.2.2 && python -m build --wheel --outdir /dist

FROM python:3.12-slim
LABEL org.opencontainers.image.title="mcp-guard" \
      org.opencontainers.image.version="0.2.0" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/Kumail786/mcp-guard"
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    MCP_GUARD_LOG_FORMAT=json MCP_GUARD_LOG_LEVEL=info
COPY --from=build /dist/*.whl /tmp/
RUN pip install --no-cache-dir /tmp/*.whl && rm /tmp/*.whl \
 && useradd --system --uid 10001 --home-dir /var/lib/mcp-guard --create-home mcpguard \
 && mkdir -p /etc/mcp-guard /var/lib/mcp-guard/audit /var/lib/mcp-guard/data && chown -R mcpguard /var/lib/mcp-guard
USER mcpguard
WORKDIR /var/lib/mcp-guard
EXPOSE 8790
# The config must set http.host: 0.0.0.0 and http.clients (the proxy refuses to serve
# without auth on a non-loopback address).
ENTRYPOINT ["mcp-guard"]
CMD ["run", "-c", "/etc/mcp-guard/guard.yaml", "--transport", "http"]
