# syntax=docker/dockerfile:1

# ── Pinned tool versions ──────────────────────────────────────────────────────
# install_tools.sh pins gau/dalfox/subjack to exact tags; the tools it installs
# via Homebrew (subfinder, httpx, nuclei, amass) are pinned here to their
# current release tags instead of resolving @latest at build time. Bump these
# deliberately, and keep them in sync with install_tools.sh.
ARG GO_VERSION=1.27.3
ARG SUBFINDER_VERSION=v2.17.0
ARG HTTPX_VERSION=v1.12.0
ARG NUCLEI_VERSION=v3.11.1
ARG KATANA_VERSION=v1.8.0
ARG AMASS_VERSION=v5.1.3
ARG FFUF_VERSION=v2.3.0
ARG GAU_VERSION=v2.2.4
ARG DALFOX_VERSION=v2.13.0
ARG SUBJACK_VERSION=v0.0.0-20260316055456-b53899ce6230
ARG SISAKULINT_VERSION=v0.4.1
ARG KERBRUTE_VERSION=v1.0.3
ARG INSTALL_CREDENTIAL_ATTACK=0

# ── Stage 1: build the Go toolchain binaries ─────────────────────────────────
FROM golang:${GO_VERSION}-bookworm AS builder

ARG SUBFINDER_VERSION
ARG HTTPX_VERSION
ARG NUCLEI_VERSION
ARG KATANA_VERSION
ARG AMASS_VERSION
ARG FFUF_VERSION
ARG GAU_VERSION
ARG DALFOX_VERSION
ARG SUBJACK_VERSION
ARG SISAKULINT_VERSION
ARG KERBRUTE_VERSION
ARG INSTALL_CREDENTIAL_ATTACK

# GOTOOLCHAIN=local makes the Go version an explicit build contract: if a
# pinned tool needs a newer toolchain than GO_VERSION, the build fails loudly
# instead of silently downloading another toolchain.
ENV GOBIN=/out GOTOOLCHAIN=local

RUN mkdir -p /out

RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go install -trimpath -ldflags="-s -w" \
      "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@${SUBFINDER_VERSION}" \
      "github.com/projectdiscovery/httpx/cmd/httpx@${HTTPX_VERSION}" \
      "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@${NUCLEI_VERSION}" \
      "github.com/projectdiscovery/katana/cmd/katana@${KATANA_VERSION}" \
      "github.com/owasp-amass/amass/v5/cmd/amass@${AMASS_VERSION}" \
      "github.com/ffuf/ffuf/v2@${FFUF_VERSION}" \
      "github.com/lc/gau/v2/cmd/gau@${GAU_VERSION}" \
      "github.com/hahwul/dalfox/v2@${DALFOX_VERSION}" \
      "github.com/haccer/subjack@${SUBJACK_VERSION}" \
      "github.com/gh-intel/sisakulint/cmd/sisakulint@${SISAKULINT_VERSION}"

RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    if [ "$INSTALL_CREDENTIAL_ATTACK" = "1" ]; then \
        go install -trimpath -ldflags="-s -w" \
          "github.com/ropnop/kerbrute@${KERBRUTE_VERSION}"; \
    fi

# ── Stage 2: runtime ─────────────────────────────────────────────────────────
FROM debian:bookworm-slim AS runtime

ARG INSTALL_CICD_SCANNER=0
ARG INSTALL_CREDENTIAL_ATTACK=0

LABEL org.opencontainers.image.title="Agentic-Bug-Hunter" \
      org.opencontainers.image.description="AI-powered bug bounty hunting — recon to report, in your terminal." \
      org.opencontainers.image.source="https://github.com/awarexone/Agentic-Bug-Hunter" \
      org.opencontainers.image.licenses="MIT"

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/home/bughunter \
    BUGHUNTER_HOME=/data

# System packages needed by the Python engine and the non-Go scanners.
# apt lists are removed in the same layer so they never reach the final image.
# theHarvester is only packaged on some Debian derivatives; it is installed
# when available rather than failing the whole extras build.
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        jq \
        nmap \
        python3 \
        python3-pip; \
    if [ "$INSTALL_CREDENTIAL_ATTACK" = "1" ]; then \
        apt-get install -y --no-install-recommends git hashcat pipx; \
        if apt-cache show theharvester >/dev/null 2>&1; then \
            apt-get install -y --no-install-recommends theharvester; \
        fi; \
    fi; \
    rm -rf /var/lib/apt/lists/*

RUN set -eux; \
    useradd --create-home --uid 10001 --shell /usr/sbin/nologin bughunter; \
    mkdir -p /data /home/bughunter/.bughunter; \
    chown -R bughunter:bughunter /data /home/bughunter

WORKDIR /app
COPY --chown=bughunter:bughunter . .
COPY --from=builder /out/ /usr/local/bin/

# Install the Python package into the system interpreter: engine.py's shebang
# uses `/usr/bin/env python3`, so the `bughunter` symlink created by install.sh
# must resolve to an interpreter that already has requests/mcp available.
RUN python3 -m pip install --no-cache-dir --break-system-packages .

# Wire up the `bughunter` CLI exactly like the documented standalone install.
RUN BBHUNTER_SKIP_DEPS=1 BBHUNTER_BIN_DIR=/usr/local/bin ./install.sh --agent standalone

RUN if [ "$INSTALL_CICD_SCANNER" = "1" ]; then \
        install -m 0755 bughunter/tools/cicd_scanner.sh /usr/local/bin/cicd_scanner; \
    fi

# Optional credential-attack extras (mirrors install_tools.sh
# --with-credential-attack). Off by default: adds ~500MB.
RUN set -eux; \
    if [ "$INSTALL_CREDENTIAL_ATTACK" = "1" ]; then \
        export PIPX_HOME=/opt/pipx PIPX_BIN_DIR=/usr/local/bin; \
        for tool in cewler cupp trevorspray crosslinked; do \
            pipx install "$tool"; \
        done; \
        mkdir -p /opt/credential-attack; \
        for repo in \
            https://github.com/LandGrey/pydictor.git \
            https://github.com/urbanadventurer/username-anarchy.git \
            https://github.com/knavesec/CredMaster.git; do \
            git clone --depth 1 "$repo" \
                "/opt/credential-attack/$(basename "$repo" .git)"; \
        done; \
        curl -fsSL \
            https://raw.githubusercontent.com/NotSoSecure/password_cracking_rules/master/OneRuleToRuleThemAll.rule \
            -o /opt/credential-attack/OneRuleToRuleThemAll.rule; \
        chown -R bughunter:bughunter /opt/credential-attack; \
    fi

USER bughunter

# Findings, recon output and hunt memory persist here across restarts.
VOLUME ["/data"]

ENTRYPOINT ["bughunter"]
CMD ["--help"]
