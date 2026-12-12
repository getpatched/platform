# syntax=docker/dockerfile:1.7
ARG BASE_IMAGE
FROM ${BASE_IMAGE}
ARG SOURCE_PACKAGE
ARG EXPECTED_VERSION
ARG BINARY_PACKAGES
ARG REGRESSION_PACKAGES
ARG APT_SOURCES_B64
ARG APT_INRELEASE_CHECKSUMS_B64
ENV DEBIAN_FRONTEND=noninteractive
RUN --mount=type=secret,id=runner-ca,target=/tmp/getpatched-runner-ca.crt,required=true \
    set -eu; \
    mkdir -p /etc/ssl/certs; \
    cp /tmp/getpatched-runner-ca.crt /etc/ssl/certs/ca-certificates.crt; \
    chmod 0644 /etc/ssl/certs/ca-certificates.crt; \
    printf 'Acquire::https::CAInfo "/etc/ssl/certs/ca-certificates.crt";\n' > /etc/apt/apt.conf.d/99getpatched-ca; \
    test -n "$APT_SOURCES_B64"; \
    test -n "$BINARY_PACKAGES"; \
    rm -f /etc/apt/sources.list.d/*; \
    printf '%s' "$APT_SOURCES_B64" | base64 -d > /etc/apt/sources.list; \
    apt-get update; \
    if [ -n "$APT_INRELEASE_CHECKSUMS_B64" ]; then \
      printf "%s" "$APT_INRELEASE_CHECKSUMS_B64" | base64 -d > /tmp/apt-inrelease.sha256; \
      sha256sum --check --strict /tmp/apt-inrelease.sha256; \
      rm /tmp/apt-inrelease.sha256; \
    fi; \
    apt-get -y dist-upgrade; \
    apt-get install -y --no-install-recommends build-essential python3 valgrind pkg-config; \
    for binary in $BINARY_PACKAGES; do \
      candidate="$(apt-cache policy "$binary" | awk '/Candidate:/ {print $2}')"; \
      test "$candidate" = "$EXPECTED_VERSION" || { \
        echo "Public candidate changed for $binary: $candidate (expected $EXPECTED_VERSION); refresh preflight, do not downgrade." >&2; \
        exit 1; \
      }; \
    done; \
    for binary in $REGRESSION_PACKAGES; do \
      candidate="$(apt-cache policy "$binary" | awk '/Candidate:/ {print $2}')"; \
      test "$candidate" = "$EXPECTED_VERSION" || { echo "Regression package candidate changed for $binary: $candidate (expected $EXPECTED_VERSION); refresh preflight, do not downgrade." >&2; exit 1; }; \
    done; \
    install_packages=""; \
    for binary in $BINARY_PACKAGES $REGRESSION_PACKAGES; do install_packages="${install_packages}${install_packages:+ }$binary=$EXPECTED_VERSION"; done; \
    apt-get install -y --no-install-recommends $install_packages; \
    dpkg-query -W $BINARY_PACKAGES 2>/dev/null || true; \
    rm -rf /var/lib/apt/lists/*
