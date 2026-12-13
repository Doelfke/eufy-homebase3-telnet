#!/usr/bin/env bash
# Dropbear SSH helper for the HomeBase 3 hub - the file-pull route verified
# to work on this firmware.
#
# Why this exists: the hub build has NO `nc` applet and hub->Mac connections
# are filtered (isolated subnets at the gateway), so hub_push-style pulls
# (hub_pull.py / `tar | nc`) cannot work. Instead we start dropbear (SSH server,
# already present in the rootfs at /usr/sbin) over a telnet session, then PULL
# everything from the Mac over SSH. Direction is always Mac -> hub.
#
# Usage:
#   ./ssh_pull.sh start              # fix /etc/dropbear, gen key, start dropbear
#   ./ssh_pull.sh pull [dest.tar]    # pull /userdata + /overlay/upper over SSH
#   ./ssh_pull.sh stop               # teardown: kill dropbear, restore symlink
#
# Env overrides:
#   HUB_IP     hub address (required unless cached in client/p2p_port.json; no fallback IP)
#   SSH_PORT   dropbear port (default 22; try 2323 if inbound 22 is filtered)
#   DEST       output folder for pulls (default ./hub_pull_out next to this script)
#
# The ssh/scp password prompt below is the hub root password (see README).

set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"

default_ip() {
    python3 - "$HERE" <<'PY'
import json, os, sys
base = sys.argv[1]
for f, key in (("client/p2p_port.json", "hub"), ("p2p_port.json", "hub"),
               ("client/dsk_cache.json", "hub_ip")):
    p = os.path.join(base, f)
    try:
        with open(p) as fh:
            j = json.load(fh)
        if j.get(key):
            print(j[key])
            break
    except Exception:
        pass
PY
}

HUB_IP="${HUB_IP:-$(default_ip)}"
if [ -z "$HUB_IP" ]; then
    echo "[-] Could not determine hub IP. Set HUB_IP env var." >&2
    exit 1
fi
SSH_PORT="${SSH_PORT:-22}"
DEST="${DEST:-$HERE/hub_pull_out}"
HUBCMD="$HERE/hubcmd.py"
HOSTKEY="/etc/dropbear/dropbear_ecdsa_host_key"

hub() { python3 "$HUBCMD" "$1" "$HUB_IP"; }

cmd_start() {
    echo "[*] Preparing /etc/dropbear + host key on $HUB_IP ..."
    # /etc/dropbear ships as a dangling symlink -> /var/run/dropbear; dropbear
    # exits instantly without keys, so replace it with a real dir + explicit key.
    hub "rm -rf /etc/dropbear; mkdir -p /etc/dropbear; /usr/sbin/dropbearkey -t ecdsa -f $HOSTKEY 2>&1 | head -2; ls -la /etc/dropbear"
    echo "[*] Starting dropbear on port $SSH_PORT (stdio detached so it survives) ..."
    hub "/usr/sbin/dropbear -r $HOSTKEY -p $SSH_PORT >/tmp/db.log 2>&1 & sleep 1; netstat -an | grep ':$SSH_PORT '"
    echo "[+] If a :$SSH_PORT LISTEN line showed up, SSH is up."
    echo "    Test:  ssh root@$HUB_IP -p $SSH_PORT   (password prompt: hub root password)"
    echo "    If inbound $SSH_PORT is filtered, retry with SSH_PORT=2323 ./ssh_pull.sh start"
}

cmd_pull() {
    local tar="${1:-$DEST/hub_pull_$(date +%Y%m%d_%H%M%S).tar}"
    mkdir -p "$(dirname "$tar")" "$DEST"
    tar="$(cd "$(dirname "$tar")" && pwd)/$(basename "$tar")"
    echo "[*] Pulling /userdata (+ /overlay/upper) from root@$HUB_IP:$SSH_PORT"
    echo "    -> $tar"
    echo "    At the password prompt enter the hub root password (see README)."
    # busybox-safe: cd / + relative names, skip swap file and lost+found
    ssh -o StrictHostKeyChecking=accept-new -p "$SSH_PORT" "root@$HUB_IP" \
        'cd / && tar cf - $(find userdata -maxdepth 1 -mindepth 1 ! -name swap ! -name "lost+found" | tr "\n" " ") overlay/upper 2>/dev/null' > "$tar"

    if [ ! -s "$tar" ]; then
        echo "[-] Received 0 bytes - is dropbear still running? (./ssh_pull.sh start)" >&2
        exit 1
    fi
    echo "[+] Received $(du -h "$tar" | cut -f1)"
    if ! tar tf "$tar" >/dev/null 2>&1; then
        echo "[-] tar verification FAILED (truncated transfer?)" >&2
        exit 1
    fi
    echo "[+] tar OK. Extracting into $DEST ..."
    tar xf "$tar" -C "$DEST"
    echo "[+] Done. Contents in $DEST/ (tarball kept: $tar)"
}

cmd_stop() {
    echo "[*] Tearing down dropbear on $HUB_IP ..."
    hub 'killall dropbear 2>/dev/null; rm -rf /etc/dropbear; ln -s /var/run/dropbear /etc/dropbear; rm -f /tmp/db.log; ls -la /etc | grep dropbear; echo TEARDOWN_DONE'
    echo "[+] SSH gone, /etc/dropbear symlink restored."
    echo "    Telnet stays up afterwards. To stop it too:"
    echo "      node trigger_telnet.js stop    (or reboot the hub)"
}

case "${1:-help}" in
    start) shift; cmd_start "$@" ;;
    pull)  shift; cmd_pull "$@" ;;
    stop)  shift; cmd_stop "$@" ;;
    *)     sed -n '2,25p' "$0" ;;
esac