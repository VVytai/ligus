# The Linux sandbox guest image builder (x86_64 or arm64 host; everything
# arm64 is cross-built or unpacked, nothing arm64 is executed).
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN apt-get update && apt-get install -y --no-install-recommends \
      gcc gcc-aarch64-linux-gnu libc6-dev make flex bison bc libssl-dev libelf-dev \
      cpio xz-utils gzip ca-certificates curl erofs-utils mmdebstrap dpkg-dev \
      python3 openssl \
    && rm -rf /var/lib/apt/lists/*
