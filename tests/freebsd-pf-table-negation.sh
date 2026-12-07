#!/bin/sh
set -eu

stage=$(mktemp -d /tmp/blankvpn-pf-negation.XXXXXXXX)
trap 'rm -rf "$stage"' EXIT
printf '192.0.2.0/24\n!192.0.2.5/32\n' > "$stage/addresses"
printf '!203.0.113.0/24\n' > "$stage/negative-only"
printf 'table <blankvpn_negation_test> persist file "%s/addresses"\ntable <blankvpn_negative_only_test> persist file "%s/negative-only"\npass in from any to <blankvpn_negation_test>\npass in from any to <blankvpn_negative_only_test>\n' "$stage" "$stage" > "$stage/pf.conf"
pfctl -nf "$stage/pf.conf"
