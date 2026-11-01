#!/bin/sh
# Build one firmware variant into its own folder, e.g.
#   ./build.sh client ours            -> build/client_ours/
#   ./build.sh server tls_psk tls13   -> build/server_tls_psk_tls13/  (TLS 1.3 variant)
# Flash it with:  idf.py -B build/client_ours -p PORT flash monitor
set -e
[ -f cfg/wifi.cfg ] || { echo "Create cfg/wifi.cfg first (copy cfg/wifi.cfg.example and edit it)"; exit 1; }
ROLE=$1; MODE=$2; EXTRA=$3
NAME=${ROLE}_${MODE}${EXTRA:+_$EXTRA}
DEFAULTS="sdkconfig.defaults;cfg/wifi.cfg;cfg/${ROLE}.cfg;cfg/${MODE}.cfg"
[ -n "$EXTRA" ] && DEFAULTS="$DEFAULTS;cfg/${EXTRA}.cfg"
idf.py -B build/$NAME -D SDKCONFIG=build/$NAME/sdkconfig -D SDKCONFIG_DEFAULTS="$DEFAULTS" build
echo "Built build/$NAME  ->  flash with: idf.py -B build/$NAME -p PORT flash monitor"
