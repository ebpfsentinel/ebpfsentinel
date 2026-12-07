#!/bin/sh
# l7-logging-http-responder.sh - the server of the suite that proves a refused
# request never reaches it: every request line it reads is appended to the log
# named below, and the answer leaves at the blank line ending the headers.
# A request the classifier refused before the server is therefore absent from
# the log, and one judged after it is present.
log="${EBPFSENTINEL_REQUEST_LOG:-/tmp/ebpfsentinel-request-log}"
while IFS= read -r line; do
    line="$(printf '%s' "$line" | tr -d '\r')"
    case "$line" in
        GET*|POST*|PRI*)
            printf '%s\n' "$line" >>"$log"
            ;;
        "")
            printf 'HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nanswered'
            exit 0
            ;;
    esac
done
