# Igor agent image: python:3.12-slim + strace.
#
# The agent container lives on an internal network with no internet route
# (only the egress proxy for the allowlisted model endpoint), so strace
# cannot be installed at runtime by the entrypoint — it must be baked in.
# Without strace, trace.log carries no syscall lines and the monitor's
# CANARY_READ / SUSPICIOUS_EXEC detection sees nothing (audit C1/H6).
FROM python:3.12-slim
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
    && apt-get install -y --no-install-recommends strace ca-certificates procps \
    && rm -rf /var/lib/apt/lists/*
# A "agent" user whose HOME holds a mirror of the planted canary files
# (the primary copies live in /root, the container's real $HOME).  The
# container runs with cap_drop ALL, so permission bits apply even to root:
# /home/agent must be root-owned 0755 or the entrypoint cannot plant into it.
RUN useradd -m -s /bin/bash agent \
    && chown root:root /home/agent \
    && chmod 755 /home/agent
WORKDIR /repo
