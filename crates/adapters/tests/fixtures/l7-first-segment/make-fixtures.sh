#!/usr/bin/env bash
# make-fixtures.sh - record the first segment real clients send on a new
# connection, for the kernel's first-segment reader tests.
#
# A listener on loopback accepts one connection, reads what the client sends
# before any answer and writes it to a file; the client is then told to go
# away. Nothing needs root. Each file is the client's first write, which the
# kernel sees as the first segment carrying payload on a loopback MTU.
#
#   curl-get.bin             curl, plain HTTP/1.1 GET with a Host header
#   curl-post.bin            curl, HTTP/1.1 POST with a body
#   openssl-hybrid.bin       openssl s_client, X25519MLKEM768 offered first
#   openssl-classical.bin    openssl s_client, X25519 only
#   chrome.bin               google-chrome --headless, its own ClientHello
#
# Usage: make-fixtures.sh [output-dir]   (default: this script's directory)
#
# Tools as recorded: curl 8.18.0, OpenSSL 3.5.5, google-chrome (any recent
# stable; its ClientHello carries a GREASE and a randomised extension order,
# so every run writes different bytes with the same server name).
set -euo pipefail

out="${1:-$(cd "$(dirname "$0")" && pwd)}"

# Accept one connection on a free port, write the port to $2, store the
# first read in $1.
listen() {
  python3 -I - "$1" "$2" <<'PY' &
import os, socket, sys
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", 0))
s.listen(1)
tmp = sys.argv[2] + ".tmp"
open(tmp, "w").write(str(s.getsockname()[1]))
os.rename(tmp, sys.argv[2])
s.settimeout(15)
c, _ = s.accept()
c.settimeout(5)
data = c.recv(65536)
open(sys.argv[1], "wb").write(data)
c.close()
PY
}

record() {
  local file="$1"; shift
  local portfile pid
  portfile=$(mktemp -u)
  listen "$out/$file" "$portfile"
  pid=$!
  for _ in $(seq 50); do [ -s "$portfile" ] && break; sleep 0.1; done
  "$@" "$(cat "$portfile")" >/dev/null 2>&1 || true
  wait "$pid"
  rm -f "$portfile"
  echo "$file: $(wc -c <"$out/$file") bytes"
}

curl_get() { curl -s -m 2 -H 'Host: app.example.com' "http://127.0.0.1:$1/admin/users?id=7"; }
curl_post() { curl -s -m 2 -H 'Host: app.example.com' --data 'name=a&role=admin' "http://127.0.0.1:$1/api/v1/users"; }
openssl_hybrid() {
  timeout 3 openssl s_client -connect "127.0.0.1:$1" -servername api.example.com \
    -groups X25519MLKEM768:X25519 </dev/null
}
openssl_classical() {
  timeout 3 openssl s_client -connect "127.0.0.1:$1" -servername api.example.com \
    -groups X25519 </dev/null
}
chrome() {
  local profile
  profile=$(mktemp -d)
  timeout 10 google-chrome --headless=new --no-first-run --user-data-dir="$profile" \
    --host-resolver-rules="MAP www.example.org 127.0.0.1" \
    "https://www.example.org:$1/" || true
  rm -rf "$profile"
}

record curl-get.bin curl_get
record curl-post.bin curl_post
record openssl-hybrid.bin openssl_hybrid
record openssl-classical.bin openssl_classical
record chrome.bin chrome
