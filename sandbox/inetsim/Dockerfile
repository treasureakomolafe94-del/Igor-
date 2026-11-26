# If apt says "Unable to locate package inetsim", change the next line to:
#   FROM kalilinux/kali-rolling
FROM debian:bookworm-slim
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
    && apt-get install -y --no-install-recommends inetsim ca-certificates \
    && rm -rf /var/lib/apt/lists/*
