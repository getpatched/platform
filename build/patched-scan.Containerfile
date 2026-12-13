# syntax=docker/dockerfile:1.7
ARG BASE_IMAGE
FROM ${BASE_IMAGE}
ARG BASELINE_VERSION
ARG EXPECTED_VERSION
ARG APT_SOURCES_B64
ARG APT_INRELEASE_CHECKSUMS_B64
ARG BINARY_PACKAGES
ARG REGRESSION_PACKAGES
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
    apt-get install -y --no-install-recommends build-essential python3 valgrind pkg-config; \
    apt-get -y dist-upgrade; \
    for binary in $BINARY_PACKAGES; do \
      candidate="$(apt-cache policy "$binary" | awk '/Candidate:/ {print $2}')"; \
      test "$candidate" = "$BASELINE_VERSION" || { echo "Baseline candidate changed for $binary: $candidate" >&2; exit 1; }; \
    done; \
    for binary in $BINARY_PACKAGES; do apt-get install -y --no-install-recommends "$binary=$BASELINE_VERSION"; done
ARG HOOK_DEPENDENCIES=""
COPY getpatched/ /tmp/getpatched/
COPY regression/ /tmp/regression/
RUN set -eu; \
    test -n "$BINARY_PACKAGES"; \
    packages=""; regression_packages=""; \
    for binary in $BINARY_PACKAGES; do \
      package="$(find /tmp/getpatched -maxdepth 1 -name "${binary}_*.deb" -print -quit)"; \
      test -n "$package"; \
      packages="${packages}${packages:+ }$package"; \
    done; \
    for binary in $REGRESSION_PACKAGES; do \
      package="$(find /tmp/regression -maxdepth 1 -name "${binary}_*.deb" -print -quit)"; \
      test -n "$package"; \
      regression_packages="${regression_packages}${regression_packages:+ }$package"; \
    done; \
    apt-get install -y --no-install-recommends $packages $regression_packages $HOOK_DEPENDENCIES; \
    for binary in $BINARY_PACKAGES; do \
      test "$(dpkg-query -W -f='${Version}' "$binary")" = "$EXPECTED_VERSION"; \
    done; \
    for binary in $REGRESSION_PACKAGES; do \
      test "$(dpkg-query -W -f='${Version}' "$binary")" = "$EXPECTED_VERSION"; \
    done; \
    rm -rf /tmp/getpatched /tmp/regression /var/lib/apt/lists/*
