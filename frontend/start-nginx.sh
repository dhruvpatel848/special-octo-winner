#!/bin/sh
set -eu
case "$AEGIS_TLS" in
  on)
    case "$AEGIS_ORIGIN" in
      https://*) ;;
      *) echo 'Direct TLS requires an HTTPS origin' >&2; exit 1 ;;
    esac
    cat > /tmp/listen.conf <<'EOF'
listen 8080 ssl;
ssl_protocols TLSv1.2 TLSv1.3;
ssl_certificate /run/ember-tls/fullchain.pem;
ssl_certificate_key /run/ember-tls/privkey.pem;
ssl_session_cache shared:TLS:8m;
ssl_session_tickets off;
add_header Strict-Transport-Security "max-age=31536000" always;
EOF
    ;;
  off)
    [ "$AEGIS_BIND" = 127.0.0.1 ] || { echo 'Plain HTTP requires loopback binding' >&2; exit 1; }
    echo 'listen 8080;' > /tmp/listen.conf
    ;;
  *) echo 'AEGIS_TLS must be on or off' >&2; exit 1 ;;
esac
exec nginx -g 'daemon off;'
