# The demo's traffic generator and its target, one small image for both.
#
#   target   - an HTTP and HTTPS server standing in for a protected service
#   attacker - sends the SYN flood
#   app      - a workload talking TLS through OpenSSL, which is what the DLP
#              probe hooks, and which can be pointed at an AI provider's name
#
# Built locally by `docker compose build`; nothing here is published. The base
# is pinned by digest all the same, so the lab a reader builds is the one that
# was tested.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

# hping3 is packaged by Debian and only in Alpine's testing branch.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl openssl python3 hping3 iproute2 \
 && rm -rf /var/lib/apt/lists/*

COPY target.py /usr/local/bin/target.py
COPY workload.py /usr/local/bin/workload.py
