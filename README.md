# HomeBase 3 Hub Toolkit

Enable root telnet on a eufy HomeBase 3 (T8030) hub via the vendor's hidden
diagnostic command (P2P cmd 1247), then pull all files off it. Use only on
devices you own.

## Setup (one-time)

```bash
npm install            # installs eufy-security-client (needed by trigger_telnet.js)
# pip install pycryptodome   # optional, only for test_telnet.py build/send
```

Point the scripts at your hub per shell, or write the IP into
`client/p2p_port.json` as `{"hub": "<ip>"}`:

```bash
export HUB_IP="<hub-ip>"
```

The Python scripts need only Python 3 stdlib otherwise.

## Quick start

Run from your own terminal, on the hub's network:

```bash
# 1. Enable telnet (needs your eufy account; prompts for 2FA/captcha if used)
EUFY_USERNAME="you@email.com" EUFY_PASSWORD="yourpass" node trigger_telnet.js
#    Stop again later with:  node trigger_telnet.js stop

# 2. Log in (password: rockchip)
python3 telnet_client.py                       # interactive root shell
python3 hubcmd.py "id; df -h; ls /userdata"    # one-shot command

# 3. Pull files (start/stop an SSH server on the hub, tar-pull over SSH)
./ssh_pull.sh start
./ssh_pull.sh pull          # -> ./hub_pull_out/  (enter password: rockchip)
./ssh_pull.sh stop          # teardown when done

# Cleanup:  ./ssh_pull.sh stop && node trigger_telnet.js stop
# (or just reboot the hub — neither service is persistent)
```

If inbound port 22 is filtered: `SSH_PORT=2323 ./ssh_pull.sh start`, then the
same env var on `pull`. Single files: `scp -O root@"$HUB_IP":/path ./`
(dropbear has no SFTP — `-O` matters).

## Stopping telnet

Don't leave an open root shell on your LAN. Telnet is **not persistent** —
the hub drops it on reboot — but while it's running, stop it with either:

```bash
# Option A: send the official stop command (cmd 1247, value 0) — same account login
EUFY_USERNAME="you@email.com" EUFY_PASSWORD="yourpass" node trigger_telnet.js stop

# Option B: kill telnetd directly from an existing session
python3 hubcmd.py "killall -9 telnetd"

# Option C: just reboot the hub
```

Also tear down the SSH server if you started it: `./ssh_pull.sh stop`.
Verify closure with `python3 test_telnet.py scan "$HUB_IP"` — port 23 should
no longer show OPEN.

## Hub access

| Thing | Value |
|-------|-------|
| Login | `root` / `rockchip` (vendor debug account baked into the rootfs) |
| Hub IP | not hardcoded — CLI arg > `HUB_IP` env > `p2p_port.json` cache |
| Telnet port | 23 |
