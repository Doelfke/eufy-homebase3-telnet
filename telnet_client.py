#!/usr/bin/env python3
"""Interactive telnet client for HomeBase 3 - sends raw bytes, no terminal mangling."""
import socket, sys, select, time, os

def _cached_hub_ip():
    """Last-discovered hub IP from cache files, or None (no hardcoded fallback)."""
    import json
    base = os.path.dirname(os.path.abspath(__file__))
    for f, key in (('client/p2p_port.json', 'hub'), ('p2p_port.json', 'hub'),
                   ('client/dsk_cache.json', 'hub_ip')):
        try:
            with open(os.path.join(base, f)) as fh:
                j = json.load(fh)
            if j.get(key):
                return j[key]
        except Exception:
            pass
    return None

# Flexible args: [ip] [port] [user] [password] — ip optional (cached default),
# port/user/password may be omitted in any trailing order.
import re
_args = list(sys.argv[1:])
_ip = None
if _args and re.match(r'^\d{1,3}(?:\.\d{1,3}){3}$', _args[0]):
    _ip = _args.pop(0)
_port = None
if _args and _args[0].isdigit() and len(_args) > 1:
    _port = int(_args.pop(0))
IP   = _ip or os.environ.get('HUB_IP') or _cached_hub_ip()
if not IP:
    print('[-] No hub IP: pass it as the first argument, set HUB_IP, '
          'or fill in client/p2p_port.json ({"hub": "<hub-ip>"}).')
    sys.exit(2)
PORT = _port if _port is not None else 23
USER = _args[0] if len(_args) > 0 else 'root'
PWD  = _args[1] if len(_args) > 1 else None

def drain(s, timeout=1.0):
    s.settimeout(timeout)
    buf = b''
    try:
        while True:
            d = s.recv(4096)
            if not d: break
            buf += d
            if len(d) < 4096: break
    except socket.timeout:
        pass
    except Exception:
        pass
    return buf

s = socket.create_connection((IP, PORT), timeout=10)
print('[*] Connected to %s:%d' % (IP, PORT))

# read banner
banner = drain(s, 2.0)
if banner:
    print('[*] Banner: %r' % banner[:120])

# send username
s.sendall((USER + '\r\n').encode())
time.sleep(0.6)
resp = drain(s, 1.5)
print('[*] After user: %r' % resp[:120])

if PWD is not None:
    # send password as exact raw bytes
    s.sendall((PWD + '\r\n').encode())
    time.sleep(1.0)
    resp = drain(s, 2.0)
    print('[*] After password: %r' % resp[:200])
    low = resp.lower()
    if b'incorrect' in low or b'fail' in low or b'denied' in low or b'login:' in low:
        print('[-] LOGIN FAILED - password rejected')
        s.close()
        sys.exit(1)
    print('[+] LOGIN APPEARS SUCCESSFUL')

# Now interactive: forward stdin <-> socket
print('[*] Interactive mode. Ctrl-] to quit.')
try:
    import termios, tty
    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    tty.setraw(fd)
    interactive = True
except Exception:
    interactive = False
    print('[!] stdin is not a TTY - using line mode (type commands, Ctrl-D to end)')

try:
    while True:
        r, _, _ = select.select([s, sys.stdin], [], [], 5)
        if s in r:
            try:
                d = s.recv(4096)
                if not d:
                    print('\n[*] Connection closed by hub')
                    break
                sys.stdout.buffer.write(d)
                sys.stdout.buffer.flush()
            except Exception:
                break
        if sys.stdin in r:
            if interactive:
                ch = sys.stdin.read(1)
                if ch == '\x1d':   # Ctrl-]
                    print('\n[*] Quitting')
                    break
                s.sendall(ch.encode())
            else:
                line = sys.stdin.readline()
                if not line:
                    break
                s.sendall(line.encode())
                # show response
                time.sleep(0.3)
                resp = drain(s, 0.5)
                if resp:
                    sys.stdout.buffer.write(resp)
                    sys.stdout.buffer.flush()
finally:
    if interactive:
        try:
            termios.tcsetattr(sys.stdin.fileno(), termios.TCSADRAIN, old)
        except Exception:
            pass
    s.close()
