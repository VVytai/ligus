# The Linux sandbox guest image builder (x86_64 or arm64 host; everything
# arm64 is cross-built or unpacked, nothing arm64 is executed).
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
# The builder's own packages come from the same pinned snapshot as the
# guest root (vm/image/SNAPSHOT), so a rebuild uses the same tools.
ARG SNAPSHOT=20261130T000000Z
RUN printf 'Types: deb\nURIs: http://snapshot.debian.org/archive/debian/%s/\nSuites: trixie trixie-updates\nComponents: main\nSigned-By: /usr/share/keyrings/debian-archive-keyring.gpg\n\nTypes: deb\nURIs: http://snapshot.debian.org/archive/debian-security/%s/\nSuites: trixie-security\nComponents: main\nSigned-By: /usr/share/keyrings/debian-archive-keyring.gpg\n' "$SNAPSHOT" "$SNAPSHOT" > /etc/apt/sources.list.d/debian.sources \
    && apt-get -o Acquire::Check-Valid-Until=false update && apt-get install -y --no-install-recommends \
      gcc gcc-aarch64-linux-gnu libc6-dev make flex bison bc libssl-dev libelf-dev \
      cpio xz-utils gzip ca-certificates curl erofs-utils mmdebstrap dpkg-dev \
      python3 openssl \
    && rm -rf /var/lib/apt/lists/*
