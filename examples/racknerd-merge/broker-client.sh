#!/trusted/sh
# Placeholder fixed interpreter/runtime; install only after external pin review.
exec /trusted/python3 -I -B /trusted/scripts/racknerd_broker.py client --socket /run/nixos-vps-merge-broker.sock "$@"
