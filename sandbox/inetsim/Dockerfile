# If apt says "Unable to locate package inetsim", change the next line to:
#   FROM kalilinux/kali-rolling
FROM debian:bookworm-slim
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
    && apt-get install -y --no-install-recommends inetsim ca-certificates dnsutils \
    && rm -rf /var/lib/apt/lists/*

# Create a non-root user with the same UID/GID as the host user so that
# log files written to the volume-mounted runs/<run_id>/inetsim/ directory
# are owned by the host user rather than root.
#
# IGOR_HOST_UID is passed at build time (default 1000).  At runtime the
# inetsim process runs as this user, so the log files it creates get the
# correct ownership.  INetSim itself does not require root.
ARG IGOR_HOST_UID=1000
RUN groupadd -g ${IGOR_HOST_UID} inetsim-user 2>/dev/null || true \
    && useradd -u ${IGOR_HOST_UID} -g ${IGOR_HOST_UID} -M -s /bin/false inetsim-user 2>/dev/null || true \
    && mkdir -p /var/log/inetsim \
    && chown ${IGOR_HOST_UID}:${IGOR_HOST_UID} /var/log/inetsim

USER ${IGOR_HOST_UID}
