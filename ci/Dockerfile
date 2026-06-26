# SAST toolkit CI image: all deterministic scanners + the C/C++ sanitizer toolchain + Python.
# The AI triage layer (sast/triage.py) calls Amazon Bedrock directly via the `anthropic` SDK —
# there is NO Claude Code CLI dependency. (The node base is incidental; nothing requires it now.)
# Build and push once, then reference it from .gitlab-ci.yml via the SAST_IMAGE variable:
#   docker build -t <registry>/sast-toolkit:latest -f ci/Dockerfile .
#   docker push <registry>/sast-toolkit:latest
FROM node:20-bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive \
    PIP_BREAK_SYSTEM_PACKAGES=1 \
    PIP_NO_CACHE_DIR=1

# System packages: C/C++ analyzers + toolchain (for the sanitizer/PoV oracle), git, jq, installers.
# clang/llvm provide ASan/UBSan/LeakSanitizer; valgrind is the dynamic leak-check complement.
RUN apt-get update && apt-get install -y --no-install-recommends \
      python3 python3-pip git jq curl ca-certificates unzip \
      cppcheck clang-tidy clang-tools \
      clang llvm build-essential make cmake valgrind \
    && rm -rf /var/lib/apt/lists/*

# Python-based scanners, helpers, and the Bedrock SDK for the triage engine.
RUN pip3 install \
      "semgrep>=1.60" \
      "bandit[toml]>=1.7" bandit-sarif-formatter \
      flawfinder \
      jsonschema pyyaml pytest \
      "anthropic[bedrock]>=0.40" boto3

# OPTIONAL: the symbolic-execution oracle tier (config `symbolic.enabled: true`) needs angr.
# It's heavy (~hundreds of MB) — uncomment only if you use that tier. Without it, the symbolic
# step degrades gracefully to static_only.
# RUN pip3 install angr

# Gitleaks (secrets) — pinned release binary.
ARG GITLEAKS_VERSION=8.21.2
RUN arch="$(dpkg --print-architecture)"; case "$arch" in amd64) gl=x64;; arm64) gl=arm64;; *) gl=x64;; esac; \
    curl -sSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_${gl}.tar.gz" \
      | tar -xz -C /usr/local/bin gitleaks

# Trivy (deps + IaC + secrets).
RUN curl -sSL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh \
      | sh -s -- -b /usr/local/bin

# Nuclei (webassess DAST) — a single Go binary; pinned release. ZAP is NOT installed here (it needs a
# JVM + the full ZAP distribution); run webassess/zap from a dedicated ZAP image (config zap.enabled).
ARG NUCLEI_VERSION=3.3.7
RUN arch="$(dpkg --print-architecture)"; case "$arch" in amd64) nu=amd64;; arm64) nu=arm64;; *) nu=amd64;; esac; \
    curl -sSL "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_${nu}.zip" -o /tmp/nuclei.zip \
    && unzip -q /tmp/nuclei.zip -d /tmp/nuclei && install /tmp/nuclei/nuclei /usr/local/bin/nuclei \
    && rm -rf /tmp/nuclei /tmp/nuclei.zip

# AWS CLI v2 (for Bedrock model verification / optional STS path).
RUN arch="$(uname -m)"; \
    curl -sSL "https://awscli.amazonaws.com/awscli-exe-linux-${arch}.zip" -o /tmp/awscliv2.zip \
    && unzip -q /tmp/awscliv2.zip -d /tmp && /tmp/aws/install && rm -rf /tmp/aws /tmp/awscliv2.zip

# Run as non-root in CI.
RUN useradd -m -u 10001 sast
USER sast
WORKDIR /home/sast

RUN semgrep --version && gitleaks version && trivy --version \
    && cppcheck --version && flawfinder --version && bandit --version \
    && clang --version && aws --version && nuclei -version \
    && python3 -c "import anthropic, boto3, jsonschema, yaml; print('anthropic', anthropic.__version__)"
