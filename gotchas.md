# gotchas.md — Recurring Mistake Rules

_Read this at the start of every session. Each entry is a rule extracted from a real mistake._

---

## [Phase 2] Pandas bitwise ops on typed Series fail — always convert to numpy first

**Mistake made twice**: Trying to fix `TypeError: unsupported operand type(s) for >>: 'Series' and 'int'`
by changing the pandas dtype (`astype(int)` → `astype(np.int32)`) while keeping the `>>` operator on the Series.
This fails for the same reason — the issue is not the dtype, it is that pandas Series does not support
Python's `>>` bitwise shift operator regardless of dtype.

**Rule**: For any bitwise operation on a pandas Series column, convert to numpy first:
```python
arr = df["col"].to_numpy(dtype=np.int32)
result = np.right_shift(arr, n) & 1
```
Never write `df["col"] >> n` or `(df["col"].astype(np.int32)) >> n`. Both fail.

**Why**: pandas Series arithmetic operators follow numpy ufunc dispatch, but bitwise shift (`>>`) is
a Python dunder (`__rshift__`) that is not delegated the same way for all dtypes stored in Arrow-backed
or non-standard dtypes (e.g., int16 from parquet).

---

## [Phase 2] imbalanced-learn SMOTE does not accept `n_jobs`

**Mistake**: Passed `n_jobs=-1` to `SMOTE()`. Raises `TypeError: unexpected keyword argument`.

**Rule**: `SMOTE` in recent imbalanced-learn versions does not parallelise via `n_jobs`.
Only pass `random_state` and `k_neighbors`:
```python
SMOTE(random_state=42, k_neighbors=5)
```

---

## [Phase 2] numpy integer types are not JSON serialisable

**Mistake**: LightGBM `feature_importances_` returns `numpy.int32` values. Passing them directly
to `json.dumps()` raises `TypeError: Object of type int32 is not JSON serializable`.

**Rule**: Always cast numpy scalars to Python natives before JSON serialisation:
```python
top10 = [(k, int(v)) for k, v in sorted(importances.items(), key=lambda x: -x[1])]
```
Apply this to any dict or list built from sklearn/lightgbm outputs before calling `json.dumps`.

---

## [Ubuntu/NM] NetworkManager NetworkingEnabled=false persists across restarts — use stop→patch→start

**Situation**: NM state file has `NetworkingEnabled=false`. All edits to the file are overwritten
when NM stops because it flushes its in-memory state (false) to disk during shutdown.

**Rule**: Never use `systemctl restart` to fix this. The correct sequence is:
```bash
systemctl stop NetworkManager       # in-memory false flushed to file — then immediately:
cat > /var/lib/NetworkManager/NetworkManager.state << 'EOF'
[main]
NetworkingEnabled=true
WirelessEnabled=true
WWANEnabled=true
EOF
systemctl start NetworkManager      # reads true from file on fresh start
```

Also: `nmcli networking on` requires polkit desktop session — fails over SSH even as root.

---

## [Ubuntu/NM] ens33 "unmanaged" — check these five things in order

If `nmcli device status` shows ens33 as `unmanaged`, diagnose in this order:

1. `cat /var/lib/NetworkManager/NetworkManager.state` — `NetworkingEnabled=false`?
2. `grep managed /etc/NetworkManager/NetworkManager.conf` — `managed=false`?
3. `systemctl is-active systemd-networkd` — active? (disable it, it conflicts with NM)
4. `ls /etc/NetworkManager/system-connections/` — any profile for ens33 present?
5. `ls -la /etc/netplan/` — permissions `777`? (netplan skips files that are world-writable)

---

## [Ubuntu/NM] netplan-generated NM profiles go to /run/ (volatile) — copy to /etc/

When `netplan apply` generates NM profiles with `renderer: NetworkManager`, the profile file
lands in `/run/NetworkManager/system-connections/` — it does not survive reboot.

**Rule**: After `netplan apply`, always copy to `/etc/`:
```bash
cp /run/NetworkManager/system-connections/netplan-ens33.nmconnection \
   /etc/NetworkManager/system-connections/netplan-ens33.nmconnection
chmod 600 /etc/NetworkManager/system-connections/netplan-ens33.nmconnection
```

---

## [snap] Content interface mounts at target/<source-basename>/ — not at target/

**Mistake made multiple times**: Assumed the content interface source `$SNAP/foo` would mount
at the target root (e.g., `$SNAP_DESKTOP_RUNTIME/`). It mounts at `$SNAP_DESKTOP_RUNTIME/foo/`.

**Rule**: The subdirectory's **basename** is always appended to the target mount point.
- `source: $SNAP/bin` → content lands at `<target>/bin/`
- `source: $SNAP/command-chain` → content lands at `<target>/command-chain/`
- `source: $SNAP` → content lands at `<target>/<revision>/` (revision basename — unusable)

Design stub snap directories to match the target subdirectory name Firefox expects:
`$SNAP_DESKTOP_RUNTIME` = `$SNAP/gnome-platform`, so:
- Desktop launch script must be at `$SNAP/command-chain/desktop-launch` (→ `gnome-platform/command-chain/desktop-launch`)
- Libraries must be at `$SNAP/libs/` (→ `gnome-platform/libs/`)

---

## [snap] libasound.so.2 not bundled in Firefox snap — must come from gnome platform

**Situation**: Firefox snap does not bundle `libasound.so.2`. The snap LD_LIBRARY_PATH only
contains snap-internal paths (not host `/usr/lib`). `ldd` inside the snap shell resolves it
(via `/lib/x86_64-linux-gnu/`) but the actual snap execution cannot — different path namespace.

**Rule**: When building a gnome platform stub for Firefox, always include:
```bash
cp /lib/x86_64-linux-gnu/libasound.so.2.0.0 $STUB/libs/
ln -sf libasound.so.2.0.0 $STUB/libs/libasound.so.2
```
Do NOT rely on `ldd` inside `snap run --shell` to validate — it uses different search paths
than the actual snap execution. Test with `snap run firefox --version` directly.

---

## [General] CLAUDE.md requires gotchas.md — create it immediately after first correction

**Mistake**: Logged Phase 2 errors only in `context-log.md`. `gotchas.md` was never created
until the user explicitly asked about rule compliance.

**Rule**: After ANY bug fix or correction — whether from the user or self-discovered — add an
entry to `gotchas.md` immediately, before moving on. The context-log records what happened;
gotchas.md records the rule to prevent recurrence.

---

## [Windows] Python command is `python`, not `python3`

**Mistake**: Used `python3` in a hook script and in a validation command without verifying it works on this machine. Made the same mistake twice in the same response.

**Rule**: On this Windows machine, the Python executable is `python`, not `python3`. Always verify with `python --version` before writing any script or command that invokes Python. Never assume `python3` exists on Windows.

**Why**: `python3` is a Linux/macOS convention. Windows typically installs Python as `python`. The machine has Python 3.13.2 at `python`.

---

## [General] Pipe-test hook scripts before declaring them done

**Rule**: After writing any hook script, always pipe-test it with the exact stdin it will receive before writing it to settings.json. Do not skip this step even for "simple" scripts.

```bash
CLAUDE_PROJECT_DIR="/path/to/project" bash ".claude/hooks/script.sh" | head -c 200
```

A hook that silently fails is worse than no hook — it gives false confidence.

---

## [Phase 4] ZeekReader #fields header must be read before seeking to end of file

**Bug**: `f.seek(0, 2)` jumps to the end of conn.log before `self._fields` is populated.
The `#fields` header only exists at the top of the file. Every subsequent data line hit the
`elif not line.startswith("#") and self._fields:` guard with `self._fields=[]`, so all records
were silently dropped. Result: L3 = 0 alerts despite Zeek running correctly.

**Rule**: When tailing any Zeek-style TSV log that has a `#fields` header at the top,
read the header first in a separate loop, then seek to end:
```python
for header_line in f:
    if header_line.startswith("#fields"):
        self._fields = header_line.rstrip("\n").split("\t")[1:]
        break
f.seek(0, 2)  # now safe to tail
```

---

## [Phase 4] Non-TCP/UDP packets cause L1 false positives — filter at parse_packet()

**Bug**: IGMP (proto=2), GRE, and other non-TCP/UDP/ICMP packets passed through
`parse_packet()` with `dst_port=0, src_port=0`. The L1 Decision Tree, trained only on
TCP/UDP firewall logs, classified these as ATTACK at conf=1.0.

**Rule**: `parse_packet()` must return `None` for any protocol not in {TCP, UDP, ICMP}.
The L1 model has no training signal for other protocols — confident wrong answers are worse
than no answer.

---

## [Phase 4] nmap -p- generates 65k Zeek conn.log entries — dedup is mandatory

**Bug**: L3 (ZeekReader) fired once per Zeek conn.log record. nmap `--sS -p-` probes all
65,535 TCP ports, producing ~50k Zeek entries in one scan. Result: 48,744 L3 alerts for
one port sweep attack.

**Rule**: `EnsembleGate` must deduplicate alerts. Key per layer:
- L1/L2: `(src_ip, dst_ip, dst_port, layer)` — suppress repeats within 15s/30s
- L3: `(src_ip, dst_ip, layer)` only — a port sweep is one attack event, not one per port

Without dedup, a single nmap scan floods the alert log and makes Wazuh integration useless.

---

## [Phase 4] Single-packet RST flows cause 5k+ L2 false positives per nmap run

**Bug**: FlowTable emitted flows with only 1 packet (fwd_pkts=1, bwd_pkts=0, dur_us=0.0).
These are Ubuntu's RST responses to nmap SYN probes. Each RST creates a new flow key
(Ubuntu→Kali:ephemeral), sets rst_flag=1, then gets emitted by the cleanup loop after 10s.
Result: 5,168 Ubuntu→Kali L2 false positives for one nmap -p- run.

**Rule**: In `FlowTable._emit()`, skip flows where `fwd_pkts + bwd_pkts < 2`.
Single-packet flows have no bidirectional signal and cannot be reliably classified.

---

## [Phase 4] Ubuntu→Kali L2/L1 FPs from victim response flows — use known-attacker suppression

**Bug**: After Kali attacks Ubuntu (hydra SSH brute force, nmap -A), Ubuntu's TCP responses
create multi-packet flows where Ubuntu=src, Kali=dst, dst_port=Kali's ephemeral port.
L2 classifies these at conf 0.91–0.93 as ATTACK. L1 fires on hping3-response packets at
conf=1.0. Result: 110+ FPs from one hydra+nmap run.

These flows pass the `fwd_pkts + bwd_pkts < 2` filter because they are genuine bidirectional
TCP flows (SYN-ACK + ACK + data), just going in the victim-response direction.

**Rule**: `EnsembleGate._emit()` must call `_mark_attacker(src_ip)` after every alert.
Before processing L1/L2 events, check `_is_response_to_attacker(dst_ip)` — if dst is a
known attacker, the flow is a victim response and must be suppressed.
Use a 5-minute TTL (`_KNOWN_ATTACKER_TTL_S = 300.0`).

**Why works**: First Kali→Ubuntu alert fires normally, marks Kali as attacker.
All subsequent Ubuntu→Kali flows are then suppressed as response traffic.
L3 is exempt (Zeek conn_state already encodes directionality).

---

## [Phase 4] L3 known-attacker suppression must also cover ICMP response flows

**Bug**: Ubuntu→Kali ICMP (type 3 = destination unreachable) logged by Zeek as a connection
with proto=icmp, conn_state=OTH. L3 model classified it as ATTACK at conf=0.91.
Kali was already in the known-attacker set from prior L2 alerts — but the L3 path
did not call `_is_response_to_attacker()`.

**Rule**: Apply `_is_response_to_attacker(dst)` to the L3 path in `EnsembleGate.process()`
before the dedup check. The same victim-response suppression that covers L1/L2 must
cover L3 — Zeek logs ICMP unreachable and RST responses just like TCP flows.

---

## [Phase 4] UDP port 53 (DNS) must be in _BENIGN_UDP_PORTS — gateway DNS is FP

**Bug**: Ubuntu→VMware gateway (192.168.100.2):53 DNS queries classified as L2 ATTACK
at conf=0.692. The gateway IP is not a known attacker, so known-attacker suppression
does not catch it.

**Rule**: Add UDP port 53 to `_BENIGN_UDP_PORTS` in `flow_aggregator.py`.
DNS queries to the local resolver are background traffic. The L2 model has no training
signal for benign DNS — it sees high-frequency short UDP flows and misclassifies them.

---

## [Phase 4] L3 dedup window must be ≥ attack script duration — 120s is too short

**Bug**: kali_attacks.sh runs 6 stages over ~30 minutes. Each stage probes port 80.
With `_L3_DEDUP_S=120`, each new probe fires a new alert every 2 minutes → 40+ alerts
for one persistent scan in a 38-minute run.

**Rule**: Set `_L3_DEDUP_S = 600` (10 minutes). One alert per attacker→victim pair
per 10-minute window is sufficient for thesis-level detection. L1/L2 still fire
independently for each new attack stage — L3 dedup only affects Zeek session alerts.

---

## [Phase 4] ICMP must be excluded from L1 — same false positive problem as IGMP

**Bug**: ICMP (proto=1) passed through `parse_packet()` with dst_port=0, src_port=0.
L1 Decision Tree classifies it as ATTACK at conf=1.0 (same failure mode as IGMP).

**Rule**: `parse_packet()` returns None for ALL non-TCP/UDP protocols, including ICMP.
L1 is trained exclusively on TCP/UDP firewall logs — port=0 is not a valid input.
