#!/bin/sh

set -eu

test -r /run/caddy-data/caddy/pki/authorities/local/root.crt
install -m 0644 /run/caddy-data/caddy/pki/authorities/local/root.crt /usr/local/share/ca-certificates/ciam-performance-root.crt
update-ca-certificates >/dev/null
export HOME=/tmp
exec su-exec 65534:65534 /usr/bin/k6 "$@"