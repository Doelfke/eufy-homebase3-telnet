#!/usr/bin/env python3
"""Pull files off the HomeBase 3 hub into a local project folder.

Automates the full exchange:
  1. Starts a TCP listener on the Mac (default port 45678).
  2. Logs into the hub over telnet (root/rockchip, HUB_IP env or cached hub IP).
  3. Tells the hub to push `tar cf - <paths> | nc <mac_ip> <port>`.
  4. Receives, verifies with `tar tf`, and extracts into the destination.

Usage:
  python3 hub_pull.py ./hub_pull        # destination folder for the pulled tar
  python3 hub_pull.py <dest_folder> [path1 path2 ...]     # custom paths
  HUB_PULL_NO_EXTRACT=1 python3 hub_pull.py <dest>        # keep tarball only

Default paths: /userdata (swap + lost+found excluded) and /overlay/upper.
Env overrides: HUB_PULL_PORT, TELNET_PORT, EUFY_TELNET_USER, EUFY_TELNET_PASS,
               HUB_PULL_TIMEOUT (receive timeout, default 1800s).
"""
import os
import socket
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hubcmd import cached_hub_ip, strip_iac  # reuse helpers

DEFAULT_PATHS = ["/userdata", "/overlay/upper"]
# /userdata children to skip when pulling everything (swap file, fs junk)
DEFAULT_SKIP = ["swap", "lost+found"]
LISTEN_PORT = int(os.environ.get("HUB_PULL_PORT", "45678"))


def local_ip_for(hub_ip):
    """Best-effort local IP that can route to the hub (no packets sent)."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect((hub_ip, 9))
            return s.getsockname()[0]
        finally:
            s.close()
    except OSError:
        pass
    # Fallbacks: ipconfig (macOS), then route table
    for cmd in (["ipconfig", "getifaddr", "en0"],):
        try:
            ip = subprocess.run(cmd, capture_output=True, text=True, timeout=5).stdout.strip()
            if ip:
                return ip
        except Exception:
            pass
    raise SystemExit("[-] Could not determine local IP; pass it via HUB_PULL_MAC_IP")


def telnet_login(ip, port, user, pwd):
    s = socket.create_connection((ip, port), timeout=10)
    s.settimeout(1.0)

    def drain(t=1.0):
        s.settimeout(t)
        buf = b""
        try:
            while True:
                d = s.recv(4096)
                if not d:
                    break
                buf += d
        except (socket.timeout, OSError):
            pass
        return strip_iac(buf)

    drain(2.0)
    s.sendall((user + "\r\n").encode())
    drain(1.5)
    s.sendall((pwd + "\r\n").encode())
    r = drain(2.0)
    if b"incorrect" in r.lower() or b"denied" in r.lower():
        s.close()
        raise SystemExit("[-] LOGIN FAILED")
    return s


def receive(listener, dest_tar, timeout):
    # Fail fast if the reverse channel is blocked (firewall/route)
    listener.settimeout(90)
    try:
        conn, addr = listener.accept()
    except socket.timeout:
        listener.close()
        raise SystemExit(
            "[-] No connection from hub within 90s.\n"
            "    Check: macOS firewall (allow incoming / temp-off), and that the\n"
            "    hub can route back to this Mac (Mac->hub routing works, so usually OK)."
        )
    print(f"[+] Hub connected from {addr[0]}:{addr[1]} — receiving...")
    conn.settimeout(timeout)
    total = 0
    last_print = time.time()
    with open(dest_tar, "wb") as f:
        while True:
            try:
                d = conn.recv(262144)
            except socket.timeout:
                print("\n[-] RECEIVE TIMEOUT mid-transfer", file=sys.stderr)
                break
            if not d:
                break
            f.write(d)
            total += len(d)
            if time.time() - last_print > 5:
                print(f"    {total / 1e6:.1f} MB", flush=True)
                last_print = time.time()
    conn.close()
    listener.close()
    return total


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(2)
    dest = os.path.abspath(sys.argv[1])
    paths = sys.argv[2:] or DEFAULT_PATHS

    hub_ip = os.environ.get("HUB_IP") or cached_hub_ip()
    if not hub_ip:
        print('[-] No hub IP: set HUB_IP env or fill in client/p2p_port.json '
              '({"hub": "<hub-ip>"}) — no IP is hardcoded.', file=sys.stderr)
        sys.exit(2)
    telnet_port = int(os.environ.get("TELNET_PORT", "23"))
    user = os.environ.get("EUFY_TELNET_USER", "root")
    pwd = os.environ.get("EUFY_TELNET_PASS", "rockchip")
    rcv_timeout = float(os.environ.get("HUB_PULL_TIMEOUT", "1800"))

    mac_ip = os.environ.get("HUB_PULL_MAC_IP") or local_ip_for(hub_ip)
    os.makedirs(dest, exist_ok=True)
    tag = time.strftime("%Y%m%d_%H%M%S")
    tarball = os.path.join(dest, f"hub_pull_{tag}.tar")

    print(f"[*] Hub: {hub_ip}:{telnet_port}   Reverse-channel Mac IP: {mac_ip}")
    print(f"[*] Paths: {' '.join(paths)}")

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("0.0.0.0", LISTEN_PORT))
    listener.listen(1)
    print(f"[*] Listening on 0.0.0.0:{LISTEN_PORT} (allow the macOS firewall prompt if shown)")

    s = telnet_login(hub_ip, telnet_port, user, pwd)
    print("[+] Telnet login OK")

    if paths == DEFAULT_PATHS:
        # Enumerate via find (busybox-safe, no --exclude syntax dependence);
        # cd / + relative names avoids leading-slash storage differences.
        skips = " ".join(f"! -name {s}" for s in DEFAULT_SKIP)
        sel = f"find userdata -maxdepth 1 -mindepth 1 {skips} | tr '\\n' ' '"
        remote = (
            f"cd / && tar cf - $( {sel} ) overlay/upper 2>/dev/null "
            f"| nc {mac_ip} {LISTEN_PORT}; echo PULL_DONE_$?"
        )
    else:
        rel = " ".join(p.lstrip("/") for p in paths)
        remote = (
            f"cd / && tar cf - {rel} 2>/dev/null "
            f"| nc {mac_ip} {LISTEN_PORT}; echo PULL_DONE_$?"
        )
    print(f"[*] Hub command: {remote}")
    s.sendall(("stty -echo 2>/dev/null; " + remote + "\r\n").encode())

    try:
        total = receive(listener, tarball, rcv_timeout)
    finally:
        try:
            s.sendall(b"stty echo 2>/dev/null\r\n")
            s.close()
        except OSError:
            pass

    if total == 0:
        print("[-] No data received", file=sys.stderr)
        sys.exit(1)
    print(f"[+] Received {total / 1e6:.1f} MB -> {tarball}")

    r = subprocess.run(["tar", "tf", tarball], capture_output=True)
    if r.returncode != 0:
        print("[-] tar verification FAILED (truncated transfer?)", file=sys.stderr)
        print(r.stderr.decode()[-500:], file=sys.stderr)
        sys.exit(1)
    print(f"[+] tar OK ({r.stdout.count(bytes([10]))} entries)")

    if os.environ.get("HUB_PULL_NO_EXTRACT"):
        print(f"[*] HUB_PULL_NO_EXTRACT set — leaving {tarball} as-is")
        return
    print(f"[*] Extracting into {dest}/ ...")
    r = subprocess.run(["tar", "xf", tarball, "-C", dest], capture_output=True)
    if r.returncode != 0:
        print("[-] Extract failed:", r.stderr.decode()[-300:], file=sys.stderr)
        sys.exit(1)
    print(f"[+] Done. Contents in {dest}/ (tarball kept for safety)")


if __name__ == "__main__":
    main()