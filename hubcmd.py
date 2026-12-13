#!/usr/bin/env python3
"""Run a single command on the HomeBase 3 hub over telnet, non-interactively.

Strips TELNET IAC negotiation bytes, disables pty echo around the command,
and waits for a __CMD_END_<rc>__ sentinel so output can be captured cleanly
or piped to a file.

Usage:
  python3 hubcmd.py "df -h; mount; ls /userdata"          # HUB_IP env or cached hub IP
  python3 hubcmd.py "cat /proc/mtd" <hub-ip>              # explicit IP
  HUB_IP=<hub-ip> EUFY_TELNET_USER=x EUFY_TELNET_PASS=y python3 hubcmd.py "id"

The hub IP is never hardcoded: CLI arg > HUB_IP env > client/p2p_port.json cache.

Exit code of this script mirrors the remote command's exit code.
"""
import json
import os
import re
import select
import socket
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))


def cached_hub_ip():
    """Hub IP from cache files, or None (no hardcoded fallback)."""
    for f, key in (("client/p2p_port.json", "hub"), ("p2p_port.json", "hub"),
                   ("client/dsk_cache.json", "hub_ip")):
        try:
            with open(os.path.join(HERE, f)) as fh:
                j = json.load(fh)
            if j.get(key):
                return j[key]
        except Exception:
            pass
    return None


def strip_iac(buf: bytes) -> bytes:
    """Remove complete telnet IAC sequences (negotiations, subnegotiation blocks)."""
    out = bytearray()
    i = 0
    n = len(buf)
    while i < n:
        b = buf[i]
        if b == 255 and i + 1 < n:
            cmd = buf[i + 1]
            if cmd in (251, 252, 253, 254):          # WILL/WONT/DO/DONT + option
                i += 3
                continue
            if cmd == 255:                            # escaped 0xFF
                out.append(255)
                i += 2
                continue
            if cmd == 250:                            # SB ... SE
                j = buf.find(b"\xff\xf0", i + 2)
                i = (j + 2) if j >= 0 else n
                continue
            i += 2                                    # other 2-byte IAC commands
            continue
        out.append(b)
        i += 1
    return bytes(out)


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(2)
    cmd = sys.argv[1]
    ip = (sys.argv[2] if len(sys.argv) > 2 else None) or os.environ.get("HUB_IP") or cached_hub_ip()
    if not ip:
        print("[-] No hub IP: pass it as an argument, set HUB_IP, "
              "or fill in client/p2p_port.json ({\"hub\": \"<hub-ip>\"}).", file=sys.stderr)
        sys.exit(2)
    port = int(os.environ.get("TELNET_PORT", "23"))
    user = os.environ.get("EUFY_TELNET_USER", "root")
    pwd = os.environ.get("EUFY_TELNET_PASS", "rockchip")
    timeout = float(os.environ.get("HUBCMD_TIMEOUT", "120"))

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
        except socket.timeout:
            pass
        except OSError:
            pass
        return strip_iac(buf)

    drain(2.0)  # banner
    s.sendall((user + "\r\n").encode())
    r = drain(1.5)
    if b"Password:" not in r and b"login:" not in r:
        pass  # some builds vary; keep going
    s.sendall((pwd + "\r\n").encode())
    r = drain(2.0)
    low = r.lower()
    if b"incorrect" in low or b"login incorrect" in low or b"denied" in low:
        print("[-] LOGIN FAILED", file=sys.stderr)
        sys.exit(1)

    sentinel = "__CMD_END_$?__"
    # disable echo so command output is clean, run, report rc via sentinel
    s.sendall(("stty -echo 2>/dev/null; " + cmd + "; echo; echo " + sentinel + "\r\n").encode())

    out = bytearray()
    deadline = time.time() + timeout
    rc = None
    pat = re.compile(rb"__CMD_END_(\d+)__")
    while time.time() < deadline:
        try:
            r, _, _ = select.select([s], [], [], 1.0)
        except OSError:
            break
        if not r:
            continue
        try:
            d = s.recv(65536)
        except OSError:
            break
        if not d:
            break
        out += strip_iac(d)
        m = pat.search(bytes(out))
        if m:
            rc = int(m.group(1))
            break

    # restore echo
    try:
        s.sendall(b"stty echo 2>/dev/null\r\n")
    except OSError:
        pass
    s.close()

    text = bytes(out)
    m = pat.search(text)
    if m:
        text = text[: m.start()]
    text = text.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    # drop the echoed command line (first line usually contains it)
    lines = text.split(b"\n")
    if lines and cmd.split(";")[0].encode()[:20] in lines[0]:
        lines = lines[1:]
    sys.stdout.buffer.write(b"\n".join(lines) + b"\n")
    sys.exit(rc if rc is not None else 1)


if __name__ == "__main__":
    main()