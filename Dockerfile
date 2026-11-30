# AigenGuard — static, local-first AI-agent repo guard.
# Zero runtime dependencies; this image only adds git (for --staged / review).
#
#   docker build -t aigenguard .
#   docker run --rm -v "$PWD:/repo" aigenguard scan /repo --pretty
#
FROM python:3.12-slim AS build
WORKDIR /src
COPY . /src
RUN pip wheel --no-cache-dir --no-deps --wheel-dir /dist .

FROM python:3.12-slim
# git is only needed for `guard --staged`, `review`, and index-based scans.
RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /dist/*.whl /tmp/
RUN python -m pip install --no-cache-dir /tmp/*.whl && rm -f /tmp/*.whl
# Run as non-root; mounted repos are read with least privilege.
RUN useradd --create-home --uid 1000 scanner \
    && git config --system --add safe.directory '*'
USER scanner
WORKDIR /repo
ENTRYPOINT ["aigenguard"]
CMD ["--help"]

LABEL org.opencontainers.image.title="AigenGuard" \
      org.opencontainers.image.description="Local-first, zero-dependency pre-commit guard that statically reviews AI-agent repositories for risky prompts, MCP permissions, and leaked AI/API keys." \
      org.opencontainers.image.source="https://github.com/vlcak27/aigenguard" \
      org.opencontainers.image.licenses="MIT"
