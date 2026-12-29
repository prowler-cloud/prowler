ARG TRIVY_VERSION=0.77.0

# Trivy is built from its release tag rather than downloaded: the 0.77.0 binary, the
# latest release, embeds Go 1.27.4 and golang.org/x/net 0.62.0 (CVE-2026-97044, -97047,
# -97048, -97049, -97050, -97053), fixed in Go 1.27.5 and x/net 0.64.0. The build fails
# unless the tag still points at TRIVY_COMMIT; go get checks x/net against sum.golang.org.
# Go back to the release binary once a Trivy release ships both fixes.
FROM golang:1.27.5-trixie@sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c AS trivy-build

ARG TRIVY_VERSION
ARG TRIVY_COMMIT=4443afacf0ed5869ea54462418ba06d9aaecdc0d
ARG TRIVY_XNET_VERSION=0.64.0
ENV GOTOOLCHAIN=local CGO_ENABLED=0

WORKDIR /src
# The x/net bump goes to a copy of go.mod outside the checkout: a clean tree at the tag is
# what makes Go stamp the binary as trivy v0.77.0, so scanners still match Trivy's own CVEs.
RUN git init -q && \
    git remote add origin https://github.com/aquasecurity/trivy.git && \
    git fetch -q --depth 1 origin tag "v${TRIVY_VERSION}" && \
    git checkout -q "v${TRIVY_VERSION}" && \
    test "$(git rev-parse HEAD)" = "${TRIVY_COMMIT}" && \
    cp go.mod go.sum /tmp/ && \
    go get -modfile=/tmp/go.mod "golang.org/x/net@v${TRIVY_XNET_VERSION}" && \
    go build -modfile=/tmp/go.mod -trimpath \
        -ldflags "-s -w -X github.com/aquasecurity/trivy/pkg/version/app.ver=${TRIVY_VERSION}" \
        -o /trivy ./cmd/trivy

FROM python:3.12.16-slim-trixie@sha256:8523d6abeb48ceae0b7240d30c5808fc26cb79c1a635bacdf19cf3baecfbec07 AS build

LABEL maintainer="https://github.com/prowler-cloud/api"

ARG POWERSHELL_VERSION=7.6.11
ENV POWERSHELL_VERSION=${POWERSHELL_VERSION}
# Opt out of PowerShell telemetry (Application Insights -> dc.services.visualstudio.com)
ENV POWERSHELL_TELEMETRY_OPTOUT=1

ARG TRIVY_VERSION
ENV TRIVY_VERSION=${TRIVY_VERSION}

ARG ZIZMOR_VERSION=1.24.1
ENV ZIZMOR_VERSION=${ZIZMOR_VERSION}

# Pinned here, not fetched with the artefact: a compromised release ships its own checksum.
ARG POWERSHELL_SHA256_AMD64=8c0150127a24e1d2058b725d205fde9c64217934f9ff7bb1b5e14ccc68a2d798
ARG POWERSHELL_SHA256_ARM64=92e565d57588b625d3f086b94101bc5b1250cc22d07f50b02b1f7313fee7ebb0
ARG ZIZMOR_SHA256_AMD64=a8000f3c683319a523d3b20df0e75457ba591f049cfcbfa98966631b56733c03
ARG ZIZMOR_SHA256_ARM64=d66e37ef8a375fb07939c630ebf9709a6e0f20242bdc3faf672a7ed97e0b768d

# High CVEs fixed in Debian trixie but not yet in the pinned base image:
#   openssl/libssl3t64/openssl-provider-legacy 3.5.10-1~deb13u1  CVE-2026-14456,
#   -14457, -18798, -54874, -63072, -63073, -63074, -63075, -63076, -75803,
#   -107494, -124709
#   libsqlite3-0 3.46.1-7+deb13u2  CVE-2026-11822, -11824
#   gzip 1.13-1+deb13u1  CVE-2026-41992
#   perl-base 5.40.1-6+deb13u1  CVE-2026-42497, -48962, -57432
#   libssh2-1t64 1.11.1-1+deb13u2  CVE-2026-58050
#   libpcre2-8-0 10.46-1~deb13u2  CVE-2026-86145, -89161
#   apt/libapt-pkg7.0 3.0.4  CVE-2026-109518
#   zlib1g 1:1.3.dfsg+really1.3.1-1+deb13u1  CVE-2026-76844, -85091
#   libzstd1 1.5.7+dfsg-1+deb13u1  CVE-2026-124851
#   passwd/login.defs 1:4.17.5-0+deb13u1  CVE-2026-150246
# Taken as a targeted --only-upgrade rather than by moving the digest: the newest
# published python:3.12-slim-trixie carries the same vulnerable versions. The three
# openssl packages are flagged separately, so all are named.
# Drop each one once the base image ships its fixed version.
# --error-on=any: a transient fetch failure would otherwise skip these upgrades silently.
# The layer cache is keyed on this instruction, not on the Debian archive: bump the date
# to take a fix for a package that is already named below.
ARG APT_SECURITY_REFRESH=2026-12-18
# hadolint ignore=DL3008
RUN echo "apt security refresh: ${APT_SECURITY_REFRESH}" && \
    apt-get update --error-on=any && apt-get install -y --no-install-recommends \
    wget \
    git \
    libicu76 \
    gcc \
    g++ \
    make \
    libxml2-dev \
    libxmlsec1-dev \
    libxmlsec1-openssl \
    pkg-config \
    libtool \
    libxslt1-dev \
    python3-dev \
    && apt-get install -y --no-install-recommends --only-upgrade \
       util-linux libssl3t64 openssl openssl-provider-legacy \
       libsqlite3-0 gzip perl-base libssh2-1t64 libpcre2-8-0 \
       apt libapt-pkg7.0 zlib1g libzstd1 passwd login.defs \
    && rm -rf /var/lib/apt/lists/*

# Install PowerShell
RUN ARCH=$(uname -m) && \
    if [ "$ARCH" = "x86_64" ]; then \
        wget --progress=dot:giga https://github.com/PowerShell/PowerShell/releases/download/v${POWERSHELL_VERSION}/powershell-${POWERSHELL_VERSION}-linux-x64.tar.gz -O /tmp/powershell.tar.gz ; \
    elif [ "$ARCH" = "aarch64" ]; then \
        wget --progress=dot:giga https://github.com/PowerShell/PowerShell/releases/download/v${POWERSHELL_VERSION}/powershell-${POWERSHELL_VERSION}-linux-arm64.tar.gz -O /tmp/powershell.tar.gz ; \
    else \
        echo "Unsupported architecture: $ARCH" && exit 1 ; \
    fi && \
    if [ "$ARCH" = "x86_64" ]; then EXPECT="$POWERSHELL_SHA256_AMD64" ; else EXPECT="$POWERSHELL_SHA256_ARM64" ; fi && \
    echo "$EXPECT  /tmp/powershell.tar.gz" > /tmp/powershell.sha256 && \
    sha256sum -c /tmp/powershell.sha256 && rm /tmp/powershell.sha256 && \
    mkdir -p /opt/microsoft/powershell/7 && \
    tar zxf /tmp/powershell.tar.gz -C /opt/microsoft/powershell/7 && \
    chmod +x /opt/microsoft/powershell/7/pwsh && \
    ln -s /opt/microsoft/powershell/7/pwsh /usr/bin/pwsh && \
    rm /tmp/powershell.tar.gz

# Install Trivy for IaC scanning
COPY --from=trivy-build /trivy /usr/local/bin/trivy
# Create trivy cache directory with proper permissions
RUN mkdir -p /tmp/.cache/trivy && \
    chmod 777 /tmp/.cache/trivy

# Install zizmor for GitHub Actions workflow scanning
RUN ARCH=$(uname -m) && \
    if [ "$ARCH" = "x86_64" ]; then \
        ZIZMOR_ARCH="x86_64-unknown-linux-gnu" ; \
    elif [ "$ARCH" = "aarch64" ]; then \
        ZIZMOR_ARCH="aarch64-unknown-linux-gnu" ; \
    else \
        echo "Unsupported architecture for zizmor: $ARCH" && exit 1 ; \
    fi && \
    wget --progress=dot:giga "https://github.com/zizmorcore/zizmor/releases/download/v${ZIZMOR_VERSION}/zizmor-${ZIZMOR_ARCH}.tar.gz" -O /tmp/zizmor.tar.gz && \
    if [ "$ARCH" = "x86_64" ]; then EXPECT="$ZIZMOR_SHA256_AMD64" ; else EXPECT="$ZIZMOR_SHA256_ARM64" ; fi && \
    echo "$EXPECT  /tmp/zizmor.tar.gz" > /tmp/zizmor.sha256 && \
    sha256sum -c /tmp/zizmor.sha256 && rm /tmp/zizmor.sha256 && \
    mkdir -p /tmp/zizmor-extract && \
    tar zxf /tmp/zizmor.tar.gz -C /tmp/zizmor-extract && \
    mv /tmp/zizmor-extract/zizmor /usr/local/bin/zizmor && \
    chmod +x /usr/local/bin/zizmor && \
    rm -rf /tmp/zizmor.tar.gz /tmp/zizmor-extract

# Add prowler user
RUN addgroup --gid 1000 prowler && \
    adduser --uid 1000 --gid 1000 --disabled-password --gecos "" prowler

# Numeric UID (1000 = prowler) so runAsNonRoot can verify it; no :GID, so groups still come from /etc/group.
USER 1000

WORKDIR /home/prowler

# Ensure output directory exists
RUN mkdir -p /tmp/prowler_api_output

COPY --chown=prowler:prowler pyproject.toml uv.lock ./

RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir uv==0.13.7

ENV PATH="/home/prowler/.local/bin:$PATH"

# Add `--no-install-project` to avoid installing the current project as a package
RUN uv sync --locked --no-install-project && \
    rm -rf ~/.cache/uv

# Invoked as a module so the base image's Python minor version is not baked
# into a site-packages path. Drop the MicrosoftTeams build SBOM: Trivy reports the npm
# tooling it declares as installed, though none ships (see .trivyignore.yaml).
RUN .venv/bin/python -m prowler.providers.m365.lib.powershell.m365_powershell && \
    rm -rf /home/prowler/.local/share/powershell/Modules/MicrosoftTeams/*/_manifest

USER 0

# Remove build-only packages from the final image after Python dependencies are installed.
# git is only needed by uv sync for the `prowler @ git+...` dependency; purging it drops perl too.
# wget stays: the compose healthcheck shells out to it.
RUN apt-get purge -y --auto-remove \
    gcc \
    g++ \
    git \
    make \
    libxml2-dev \
    libxmlsec1-dev \
    libxmlsec1-openssl \
    libxmlsec1t64 \
    libxmlsec1t64-openssl \
    pkg-config \
    libtool \
    libxslt1-dev \
    python3-dev \
    gnupg \
    apt-transport-https \
    && rm -rf /var/lib/apt/lists/*

# pip is build-only; the entrypoint runs uv against the prepared venv. uv stays.
RUN rm -rf /usr/local/lib/python3.12/site-packages/pip \
    /usr/local/lib/python3.12/site-packages/pip-*.dist-info \
    /home/prowler/.local/lib/python3.12/site-packages/pip \
    /home/prowler/.local/lib/python3.12/site-packages/pip-*.dist-info \
    /usr/local/bin/pip /usr/local/bin/pip3 /usr/local/bin/pip3.12 \
    /home/prowler/.local/bin/pip /home/prowler/.local/bin/pip3 /home/prowler/.local/bin/pip3.12

USER 1000

COPY --chown=prowler:prowler src/backend/ ./backend/
COPY --chown=prowler:prowler docker-entrypoint.sh ./docker-entrypoint.sh

WORKDIR /home/prowler/backend

# Development image
FROM build AS dev

ENTRYPOINT ["../docker-entrypoint.sh", "dev"]

# Production image
FROM build

ENTRYPOINT ["../docker-entrypoint.sh", "prod"]
