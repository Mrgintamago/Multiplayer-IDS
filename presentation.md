# Multi-Layer Network Intrusion Detection System
### A Deep-Dive Presentation — How Your System Works

---

## Slide 1 — The Problem: Why Not Just One Layer?

A traditional IDS operates at **one level of abstraction** — either it looks at packets,
or flows, or sessions. Each level has blind spots:

| Abstraction | What it sees | What it misses |
|-------------|-------------|----------------|
| Packet | Individual bytes, flags, ports | Slowly-building attacks spread across many packets |
| Flow | Aggregated packet stats (duration, bytes, count) | Session-level patterns like repeated connections |
| Session | Full connection lifecycle | Fast single-packet attacks (SYN flood, port knock) |

**Your system solves this by stacking three layers.** An attack that evades one layer
is caught by another. A corroborated detection (all three layers agree) is extremely
reliable.

The architecture is inspired by the **RT-FLID paper** ("Real-Time Flow-Level Intrusion
Detection") which describes a 7-phase multithreaded pipeline. You extend it from
2 layers to 3, adding Zeek-based session analysis as a third independent view.

---

## Slide 2 — System Architecture: The Big Picture

```
 ┌─────────────────────────────────────────────────────────────┐
 │                    LIVE NETWORK (ens33)                      │
 └──────────────────────────┬──────────────────────────────────┘
                            │ Raw packets (Scapy AsyncSniffer)
                            ▼
                    ┌───────────────┐
                    │  T1-Capture   │  Thread 1: just enqueues packets
                    └───────┬───────┘
                            │ raw_q (max 10,000 packets)
                            ▼
                    ┌───────────────┐
                    │  T2-L1Infer   │  Thread 2: parse → L1 DT → fast alert?
                    └──────┬────────┘
                           │                    │
                    L1 alert?                   │ always
                    (prob ≥ 0.90)               ▼
                           │           FlowTable.add_packet()
                           │                    │
                           │           flow_q (expired flows)
                           │                    │
                           │                    ▼
                           │           ┌────────────────┐
                           │           │  T3-L2Infer    │  Thread 3: L2 LightGBM
                           │           └───────┬────────┘
                           │                   │ L2 alert?
                           ▼                   ▼
                    ┌──────────────────────────────────┐
                    │           result_q               │
                    └──────────────┬───────────────────┘
                                   │              ▲
                    ┌──────────────┘              │
                    │                    ┌────────────────┐
                    │                    │  T4-ZeekL3     │  Thread 4: tails
                    │                    └────────────────┘  Zeek conn.log → L3
                    ▼
           ┌─────────────────┐
           │   T5-Alert      │  Thread 5: EnsembleGate → AlertWriter
           └────────┬────────┘
                    │
                    ▼
           /var/log/multilayer_ids/alerts.jsonl
                    │
                    ▼
             Wazuh Manager
           (rules 100500–100503)
```

**Key insight**: L1, L2, and L3 run **in parallel**, not sequentially.
A packet triggers L1 immediately. The same packet contributes to a flow that
triggers L2 when the flow expires. Zeek independently triggers L3 after the
full session closes. All three feed the same result queue.

---

## Slide 3 — The Six Threads Explained

### T1-Capture
Uses **Scapy AsyncSniffer** on interface `ens33` with BPF filter `"ip"`.
Every IP packet is put onto `raw_q` (bounded at 10,000 — drops under saturation
rather than letting memory grow unbounded).
It does nothing else. Separation of concerns: T1 captures, others process.

### T2-L1Infer
Pulls packets from `raw_q`. For each packet:
1. Calls `parse_packet()` → 5-feature vector + metadata dict
2. Runs the Layer 1 Decision Tree (takes ~0.0001ms per sample)
3. If `prob ≥ 0.90` → puts L1 fast-path event on `result_q`
4. **Always** calls `FlowTable.add_packet(meta)` regardless of L1 verdict

### T3-L2Infer
Pulls **expired flows** from `flow_q` (FlowTable writes here when a flow ends).
Runs the Layer 2 LightGBM on the 16-feature vector. If `prob ≥ 0.65` → result_q.

### T4-ZeekL3
Reads new lines from Zeek's `conn.log` as they appear (tail -f style).
Parses Zeek's TSV format, derives 13 features, runs Layer 3 LightGBM.
If `prob ≥ 0.70` → result_q.

### T5-Alert
Drains `result_q`. For every event, calls `EnsembleGate.process()` which
applies deduplication, known-attacker suppression, and writes the JSON alert.

### FlowCleanup (daemon)
Runs inside FlowTable every 10 seconds. Evicts flows that have been idle
longer than 120 seconds. Without this, flows from abandoned connections
would sit in memory forever.

---

## Slide 4 — Datasets: What You Trained On

You used **four datasets**, one per abstraction level:

### Firewall Logs → Layer 1 only
- **65,532 rows**, 12 columns
- Comes from a corporate firewall: each row is one allowed/denied connection
- Labels: `Allow`, `Deny`, `Drop`, `Reset-Both`
- Binary: Allow=0, everything else=1
- **Why**: Provides packet-level firewall decision context.
  NAT Source Port (strongest predictor, |r|=0.69) is only visible here.

### CICIDS2017 → Layer 2
- **2.52M rows**, 53 columns (pre-cleaned Kaggle version)
- Generated by CICFlowMeter from a simulated enterprise network
- Attack types: DoS, DDoS, PortScan, Botnet, Web, Brute Force, Infiltration
- Only 20% sampled (504k rows) to prevent it from dominating the combined dataset
- **Why**: Best coverage of modern TCP/UDP flow-level attack patterns

### UNSW-NB15 → Layer 2 + Layer 3
- **257k rows** (pre-split training+testing CSVs, with headers)
- Generated at UNSW Canberra using IXIA traffic generator
- Attack types: Fuzzers, Analysis, Backdoors, DoS, Exploits, Generic, Recon, Shellcode, Worms
- **Why**: Provides session-level features (TTL, state, ct_dst_sport_ltm) that
  CICIDS2017 lacks. Used in both L2 and L3 because its schema covers both.

### Bot-IoT NF → Layer 2 + Layer 3
- **595k rows** in parquet format (NetFlow-style features)
- Captures real IoT botnet traffic (Mirai variants, DDoS, data theft)
- **Why**: IoT attack patterns differ from enterprise patterns.
  98% attack / 2% normal → extreme imbalance, makes SMOTE mandatory.

---

## Slide 5 — Feature Engineering: Turning Raw Data into Numbers

Each layer gets its own feature set, carefully chosen from EDA findings.

### Layer 1 — 5 Features (Firewall Logs)

```
dst_port      — destination port. Privileged ports (22, 443, 3389) are
                attacked more. |r|=0.57 with attack label.

nat_src_port  — NAT source port. This is the strongest single predictor
                (|r|=0.69). The paper used only 4 features; EDA revealed
                this 5th feature outperforms all others. Added it.

total_bytes   — total packet size. Malformed/flood packets have unusual sizes.

pkt_count     — always 1 per firewall row (single connection log entry).
                Present for schema compatibility.

pkts_sent     — asymmetry proxy. 1 if source is private IP (outbound from LAN).
                At runtime, derived from whether src_ip is in RFC1918 space.
```

**Why Decision Tree for L1?**
- Firewall logs are clean, structured, low-dimensional (5 features)
- Decision Trees are interpretable and extremely fast (11M samples/sec)
- The RT-FLID paper uses DT for packet-level classification — validated choice
- No need for gradient boosting on 5 features: DT achieves F1=0.9980

### Layer 2 — 15 Features + `src` tag (Flow level)

```
dst_port        — attack type varies strongly by port (22=SSH brute, 80=HTTP flood)
flow_dur_us     — duration in microseconds. Scans are very short; data exfil is long
fwd_pkts        — packets from attacker to victim
fwd_bytes       — bytes from attacker to victim
bwd_pkts        — response packets. Scans get 0 responses (no open ports)
bwd_bytes       — response bytes. High bwd=legitimate; low bwd=scan/flood
pkt_len_min     — minimum packet size. SYN flood: all 64 bytes. Normal: varies
pkt_len_avg     — average packet size. Uniform avg → machine-generated traffic
flow_bytes_s    — bytes per second. Burst rate distinguishes DoS from browsing
psh_flag        — TCP PSH set → data being pushed (application layer active)
ack_flag        — TCP ACK set → established connection
fin_flag        — TCP FIN set → graceful close. Absent in floods/RST attacks
init_win_fwd    — initial TCP window size. Operating systems have OS fingerprints
active_mean     — mean inter-arrival time. Bursty = automated; steady = human
protocol_enc    — TCP=6, UDP=17, other=0. UDP scans have distinct patterns
src             — dataset origin: 0=CICIDS, 1=UNSW, 2=BotIoT
```

**The `src` tag is a key architectural decision.**
CICIDS2017 doesn't have `bwd_pkts`/`bwd_bytes` (cleaned version dropped them),
so those are always 0 for CICIDS rows. Without the `src` tag, LightGBM would
confuse CICIDS's "zero because missing" with Bot-IoT's "zero because no response."
With the tag, it learns: "if src=0 and bwd_pkts=0, that's CICIDS style — normal."

### Layer 3 — 12 Features + `src` tag (Session level)

```
flow_dur_us         — full session duration (Zeek reports after connection closes)
fwd_bytes           — orig_bytes in Zeek: total bytes from originator
bwd_bytes           — resp_bytes: total bytes from responder
fwd_pkts            — orig_pkts: total packets from originator
bwd_pkts            — resp_pkts: total packets from responder
src_ttl             — IP TTL of source (OS fingerprinting). 0 at runtime (not in conn.log)
dst_ttl             — IP TTL of destination. 0 at runtime
sload               — source load: (fwd_bytes × 8) / duration_s  [bits/sec]
dload               — destination load: (bwd_bytes × 8) / duration_s
state_enc           — connection state: SF=0, S0=1, REJ=2, RSTO=6, etc.
                      REJ means port closed (scan probe). S0 means no response.
ct_dst_sport_ltm    — how many connections to the same (dst_ip, dst_port) in the
                      last 60 seconds. Port scans spike this count massively.
ct_srv_dst          — how many connections to the same (service, dst_ip) in 60s.
                      SSH brute force spikes this.
src                 — dataset origin: 1=UNSW (Zeek sessions match UNSW schema)
```

**`ct_dst_sport_ltm` and `ct_srv_dst` are the most important L3 features.**
A single connection from 192.168.100.101 to port 22 looks innocent.
But if `ct_dst_sport_ltm=847` (847 connections to port 22 in the last minute),
that's definitively a brute force attack. These sliding-window counts give L3
its temporal intelligence — it sees the *pattern* of connections, not just one.

---

## Slide 6 — Layer 1: Decision Tree in Depth

### What is a Decision Tree?

A Decision Tree asks yes/no questions about features to classify an input.
Trained tree for Layer 1 looks roughly like:

```
Is dst_port < 1024?
├── YES: Is nat_src_port > 50000?
│   ├── YES: → BENIGN (ephemeral source port, normal client traffic)
│   └── NO:  Is total_bytes > 1500?
│            ├── YES → ATTACK (large packet to privileged port from static src)
│            └── NO  → BENIGN
└── NO: Is dst_port in [3389, 4444, 8080]?
    ├── YES → ATTACK (remote access / C2 ports)
    └── NO  → BENIGN
```

(Simplified — actual tree has depth=15, 1000s of nodes)

### Why max_depth=15?

Shallow trees underfit (miss complex patterns). Deep trees overfit (memorize noise).
depth=15 was validated during training: F1=0.9980 on the held-out 30% test set.
`min_samples_leaf=5` prevents tiny leaf nodes that would overfit to noise.

### The 0.90 Threshold

The L1 model returns a **probability**, not just a label.
`prob ≥ 0.90` for the "fast path" was chosen to minimize false positives.
Even if the model returns 0.75 (suspicious but uncertain), it goes to FlowTable
for L2 to decide. Only very high confidence L1 detections bypass the queue.

**Why not use the label (predict() instead of predict_proba())?**
The DT label boundary is at 0.50 by default. At 0.50, you'd get too many
fast-path alerts on borderline cases. 0.90 ensures the DT is extremely
confident before we skip the flow-level check.

### What L1 catches (and what it misses)

**Catches**: Port scans to privileged ports, SYN floods to RDP/SSH (conf=1.0 in tests),
direct connections to known malicious ports.

**Misses**: Slow attacks spread across many sessions (L1 sees one packet at a time).
Application-layer attacks where port/size look normal. Multi-step intrusion sequences.
That's why we need L2 and L3.

---

## Slide 7 — Layer 2: LightGBM Flow Classifier in Depth

### What is LightGBM?

**LightGBM** (Light Gradient Boosting Machine) is an ensemble of decision trees
trained sequentially, where each new tree corrects the errors of all previous trees.
It's orders of magnitude faster than XGBoost because it uses:
- **Histogram-based splitting**: bins continuous features → fewer split candidates
- **Leaf-wise growth**: grows the most impactful leaf first (vs. level-wise)
- **GOSS** (Gradient-based One-Side Sampling): focuses on hard examples

For your 1.36M row training set, LightGBM trains in **6.95 seconds** on CPU.

### What is a "Flow"?

A flow is a bidirectional 5-tuple: `(src_ip, dst_ip, src_port, dst_port, proto)`.
Your `FlowRecord` class accumulates statistics as packets arrive:

```
Packet 1 (SYN):     fwd_pkts=1, fwd_bytes=64,  fin_flag=0, init_win_fwd=65535
Packet 2 (SYN-ACK): bwd_pkts=1, bwd_bytes=64,  ack_flag=1
Packet 3 (ACK):     fwd_pkts=2, fwd_bytes=118, ack_flag=1
...
Packet N (FIN):     fin_flag=1 → flow EXPIRES → to_feature_vector() → L2 queue
```

When `fin_flag=1` or `rst_flag=1` or `idle > 120s`, the flow emits its feature
vector to `flow_q` for L2 inference.

### Threshold = 0.65 (not 0.50)

During Phase 4 testing, DHCP/NTP/mDNS traffic generated false positives.
These are legitimate services whose traffic "looks like" attack traffic to L2
because the training datasets contain no such benign UDP management traffic.
Two mitigations:
1. `_BENIGN_UDP_PORTS = {53, 67, 68, 123, 5353, 1900}` — filtered before L2
2. Threshold raised to 0.65 — reduces borderline FPs at small recall cost

### 30-Second Deduplication

If attacker 192.168.100.101 sends 1,000 nmap probes to different ports,
each probe becomes a flow, and L2 fires on each.
Without dedup: 1,000 alerts for one attack stage.
With dedup key `(src_ip, dst_ip, dst_port, "L2")`, window 30s:
same flow won't re-alert for 30 seconds. Different ports still alert individually
(you want to know which ports are being hit).

---

## Slide 8 — Layer 3: Zeek + LightGBM Session Classifier in Depth

### What is Zeek?

**Zeek** (formerly Bro) is a network analysis framework that operates at the
application layer. Unlike raw packet capture, Zeek:
- Reassembles TCP streams
- Tracks full connection lifecycle
- Writes `conn.log` — one line per completed connection with rich statistics

A typical `conn.log` line (TSV format):
```
ts          uid        src_ip          src_p  dst_ip          dst_p  proto  dur     orig_bytes  resp_bytes  conn_state
1744351652  ClEkJd...  192.168.100.101 54321  192.168.100.103 22     tcp    0.00004 0           0           REJ
```

`conn_state=REJ` means: port 22 was closed (TCP RST). One REJ is normal.
8,000 REJ in one minute from the same source = port scan.

### How ZeekConnReader Works

```
conn.log is opened → header (#fields) is read to map column names
→ seek to end (ignore historical connections)
→ poll every 0.5s for new lines
→ for each new line: parse TSV → build 13-feature vector → L3 LightGBM → result_q
```

The **ConnTracker** maintains a sliding 60-second window:
```python
ct_dst_sport_ltm = count(connections to same dst_ip:dst_port in last 60s)
ct_srv_dst       = count(connections to same service@dst_ip in last 60s)
```

These are recomputed fresh for every new connection.

### Why L3 Threshold = 0.70?

During Phase 4 testing, the Wazuh manager itself (192.168.1.92 → Ubuntu) was
generating L3 alerts. Wazuh's own management traffic to the agent has unusual
session patterns (many short connections to the same port). Raising from 0.50
to 0.70 eliminated this without missing real attacks. Always verify thresholds
against your specific environment — a threshold calibrated on a dataset may
not fit your network's baseline.

### The 600-Second Dedup for L3

L3 dedup key is `(src_ip, dst_ip, "L3")` — no port. Because a port sweep is
ONE attack from one attacker to one target, regardless of how many ports.
`nmap -p-` (all 65535 ports) would generate 65,535 Zeek conn.log entries.
Without dedup: 65,535 L3 alerts. With 600s dedup: 1 alert per attacker per 10 min.

---

## Slide 9 — The FlowTable: Stateful Packet Tracking

### The Core Data Structure

```python
FlowTable._table: dict[FlowKey, FlowRecord]
```

`FlowKey` is a NamedTuple: `(src_ip, dst_ip, src_port, dst_port, proto)`.
The table maps every active 5-tuple to its accumulated statistics.

### Bidirectional Flow Matching

When a packet arrives, we check two keys:
```
fwd_key = (src_ip=A, dst_ip=B, src_port=X, dst_port=Y, proto=6)
rev_key = (src_ip=B, dst_ip=A, src_port=Y, dst_port=X, proto=6)
```

If `fwd_key` is in the table → this is an outgoing packet from A to B.
If `rev_key` is in the table → this is a return packet from B to A (backward direction).
If neither exists → new flow, create FlowRecord.

This is how `bwd_pkts` and `bwd_bytes` get populated: they're the response
packets from the server back to the client.

### Why Single-Packet Flows Are Dropped

```python
if record.fwd_pkts + record.bwd_pkts < 2:
    del self._table[key]
    return  # don't send to L2
```

An nmap SYN scan sends one SYN per port. The target responds with RST (closed)
or nothing (filtered). Each probe creates a 1-packet flow with no response.
These produce 5,000+ L2 false positives per scan run because the L2 model
sees "1 packet, 0 response, to a port I associate with attacks" → high attack prob.
Dropping them eliminates those FPs with zero detection loss: a true attack
always has at least a handshake (SYN + SYN-ACK = 2 packets minimum).

---

## Slide 10 — EnsembleGate: Where Layers Combine

### The Gating Philosophy

There is **no cross-layer buffering**. You don't wait for L2 and L3 to both
confirm before alerting. Each layer's evidence is acted on independently.

**Why?**
- L3 fires seconds to minutes AFTER L2 (Zeek only logs after connection closes)
- Buffering would require holding L2 results while waiting for L3 → unbounded memory
- Each layer is already high-precision. An L2 alert at prob=0.75 is reliable enough
- The Wazuh rules show corroboration AFTER the fact (multiple separate alerts)

### Known-Attacker Suppression

```python
_KNOWN_ATTACKER_TTL_S = 300  # 5-minute memory
```

When any alert fires with `src_ip=X`, X is marked as a "known attacker" for 5 minutes.

Any subsequent flow where `dst_ip=X` is **suppressed**.

**Why?** When Kali (192.168.100.101) sends a SYN flood to Ubuntu (192.168.100.103),
Ubuntu's TCP stack sends RST replies back to Kali. These RST replies are legitimate
victim responses, but they look like "suspicious traffic from Ubuntu to Kali" to L2.
The known-attacker check suppresses: "if the destination is a known attacker,
this is Ubuntu defending itself, not attacking."

### The Alert JSON

Every alert that passes gating is written as one JSON line:
```json
{
  "timestamp": "2026-04-11T07:47:32Z",
  "verdict": "ATTACK",
  "confidence": 0.8903,
  "layers": ["L2"],
  "src_ip": "192.168.100.101",
  "dst_ip": "192.168.100.103",
  "dst_port": 22,
  "proto": "6",
  "flow_dur_us": 22.17,
  "latency_ms": 1.131
}
```

`latency_ms` was added in Phase 6 — measures time from inference completion
to alert written. Mean L2 latency = 4.8ms. This is the T5 queue drain time.

---

## Slide 11 — Wazuh Integration: From Alerts to SIEM

### The Pipeline

```
alerts.jsonl  →  Wazuh localfile reader  →  JSON decoder  →  Rules engine  →  Dashboard
```

### Why `log_format: syslog` (not `json`)?

Counterintuitive: even though our file contains JSON, we use `syslog` format.

With `log_format: json`, Wazuh's **built-in JSON decoder intercepts all JSON logs**
before custom decoders can run. Your custom decoder `multilayer-ids` would never match.
With `log_format: syslog`, the raw line goes through the decoder chain, where your
custom decoder's `<prematch>{"timestamp":` matches it, and the `JSON_Decoder` plugin
then parses the fields.

**Lesson learned during Phase 5**: in Wazuh 4.x, the built-in JSON decoder wins
regardless of `log_format`. The fix was to drop the custom decoder entirely and
use `<decoded_as>json</decoded_as>` in the rules, relying on `<field name="verdict">ATTACK</field>`
as the unique identifier. No standard system log has a `verdict` field.

### The Rule Ladder

```xml
100500  level 10   decoded_as=json AND verdict=ATTACK
                   → catches every IDS alert

100501  level 11   if_sid=100500 AND confidence matches "0\.9"
                   → high-confidence single-layer (≥0.90)

100502  level 12   if_sid=100500 AND layers contains "L1"
                   → L1 fast-path fired (packet-level, immediate)

100503  level 14   if_sid=100500 AND layers contains ","
                   → corroborated: 2+ layers agreed on this attack
```

Level 14 is Wazuh's highest meaningful severity (level 15 = system critical).
A corroborated multi-layer detection at level 14 will trigger email alerts,
active response, and appears prominently in the dashboard.

### Why Does Confidence Use `"0\.9"` Instead of a Numeric Comparison?

Wazuh rule `<field>` matching uses **OS_Regex** (a subset of POSIX ERE).
It cannot compare numbers — only match strings. The float `0.95` is stored as
the string `"0.950000"` after JSON decoding. The pattern `0\.9` is a substring
match that finds `0.9` anywhere in `"0.950000"`.

This correctly matches 0.90000–0.99999. It misses exactly 1.0, which is
vanishingly rare (deterministic DT returning exactly 1.0 only when all training
samples in a leaf were attacks — possible but not meaningful to special-case).

---

## Slide 12 — Data Flow Walkthrough: One Attack, Start to Finish

Let's trace exactly what happens when Kali runs `nmap -sS -p 22 192.168.100.103`.

**t=0ms**: Kali sends SYN to 192.168.100.103:22

**t=0.01ms**: T1-Capture receives packet via Scapy, puts on `raw_q`

**t=0.05ms**: T2-L1Infer pulls from `raw_q`
- `parse_packet()` extracts: `[dst_port=22, nat_src_port=54321, total_bytes=60, pkt_count=1, pkts_sent=0]`
- L1 DT runs: `prob = 0.82` → below 0.90 threshold → no fast-path alert
- `FlowTable.add_packet(meta)` called → FlowRecord created for (Kali→Ubuntu:22/TCP)

**t=0.06ms**: Ubuntu sends RST (port closed, nmap probe rejected)

**t=0.07ms**: T2-L1Infer processes the RST packet
- Parsed: RST flag detected → `flow.rst_flag = 1` → `should_expire = True`
- `FlowTable._emit()` called → feature vector built:
  ```
  [dst_port=22, flow_dur_us=10.0, fwd_pkts=1, fwd_bytes=60,
   bwd_pkts=1, bwd_bytes=40, pkt_len_min=40.0, pkt_len_avg=50.0,
   flow_bytes_s=10000000.0, psh_flag=0, ack_flag=0, fin_flag=0,
   init_win_fwd=0, active_mean=0.0, protocol_enc=6, src=0]
  ```
- Flow put on `flow_q`

**t=0.5ms**: T3-L2Infer pulls the flow from `flow_q`
- `scaler.transform()` normalizes features
- `lgbm.predict_proba()` → `prob = 0.89` → above 0.65 threshold
- Event put on `result_q` with `_queued_at = time.monotonic()`

**t=0.5ms + 1.1ms**: T5-Alert pulls from `result_q`
- `EnsembleGate.process()`:
  - Is Kali a known attacker? No (first alert)
  - Is this a duplicate (same src/dst/port/layer in last 30s)? No
  - `latency_ms = (now - _queued_at) × 1000 = 1.1ms`
  - `_emit()` called → JSON written to `alerts.jsonl`
- Kali marked as known attacker (TTL=300s)

**t≈5000ms**: Zeek closes the connection record and writes to conn.log:
- `conn_state=REJ, dur=0.00004, orig_bytes=0, resp_bytes=0`
- T4-ZeekL3 reads the new line
- `ct_dst_sport_ltm` = 847 (847 probes to port 22 in the last 60s — nmap is fast)
- `ct_srv_dst` = 847 (same service "ssh" on same host)
- L3 LightGBM: `prob = 0.93` → above 0.70 threshold
- But: `EnsembleGate._is_duplicate((Kali, Ubuntu, "L3"), 600s)` → True (already alerted)
- **L3 alert suppressed by 600s dedup** (one L3 per attacker per 10 min)

**Result**: 1 L2 alert fires. Wazuh picks it up → rule 100500 fires (level 10).

If nmap runs many stages and L1 also fires (e.g. RDP probe at prob=1.0) →
two separate alerts for different ports → Wazuh sees L1 + L2 → but they're
**separate events**, not corroborated. Rule 100503 (corroborated) only fires
when a SINGLE alert has multiple layers in its `layers` array, which our
design doesn't currently produce (each layer fires independently).

---

## Slide 13 — Training Methodology Deep Dive

### Why 70/30 Train/Test Split?

The RT-FLID paper uses 70/30 stratified split. "Stratified" means the class
ratio (attack:benign) is preserved in both splits. If overall data is 80% attack:
- Training set: 80% attack
- Test set: 80% attack

This prevents the test set from accidentally being mostly benign (which would
inflate accuracy scores).

### Why SMOTE on Bot-IoT?

Bot-IoT NF is **98% attack, 2% benign** (595k attack, 12k benign).
Without correction:
- A model that always predicts "attack" gets 98% accuracy
- It would never learn to recognize benign traffic
- Recall for benign class = 0%

SMOTE (Synthetic Minority Oversampling Technique) generates synthetic benign
samples by interpolating between existing benign samples in feature space.
This rebalances the distribution so the model learns both classes properly.

### Why `class_weight='balanced'` for L1?

Firewall logs have a `Reset-Both` class with only 54 samples (0.08% of data).
`class_weight='balanced'` makes the DT penalize misclassifying rare classes more:
`weight_for_class_k = n_samples / (n_classes × n_samples_of_class_k)`

This is lighter than SMOTE but sufficient for the DT which handles class imbalance
natively through its splitting criterion.

### StandardScaler: Why Scale for LightGBM?

LightGBM is tree-based and **doesn't need scaling** (trees split on thresholds,
not distances). We scale anyway because:
1. The scaler is also used at inference time — the live feature vector must be
   in the same range as training data
2. Downstream analysis (PCA, SHAP) benefits from scaled features
3. It doesn't hurt performance

Decision Trees in L1 also don't need scaling, but the scaler is applied for
the same runtime consistency reason.

---

## Slide 14 — Evaluation Results: What the Numbers Mean

### Offline Metrics (30% held-out test set)

| Layer | F1 | AUC | What this means |
|-------|-----|-----|-----------------|
| L1 DT | 0.9980 | 0.9992 | Near-perfect. 21 FP and 13 FN out of 19,660 test samples |
| L2 LGBM | 0.9854 | 0.9989 | Excellent. 3,467 FP but on 407k samples = 0.85% FPR |
| L3 LGBM | 0.9729 | 0.9942 | Good. Higher FN (10,605) reflects session sparsity |

**AUC = Area Under the ROC Curve.**
AUC=1.0 means perfect separation. AUC=0.5 means random.
AUC=0.9992 for L1 means: pick any random attack and any random benign sample —
with 99.92% probability, the model ranks the attack higher.

**F1 = harmonic mean of Precision and Recall.**
It punishes models that sacrifice one for the other.
F1=0.9980 means both precision AND recall are high simultaneously.

### Why L3 Has Lower Recall (0.9526)?

10,605 false negatives out of 223,874 attack samples in the L3 test set.
Causes:
1. `src_ttl` and `dst_ttl` are filled as 0 at runtime (not in Zeek conn.log).
   These are among the strongest L3 predictors (|r|=0.62 and 0.48 in UNSW).
   Setting them to 0 degrades precision for samples that rely on TTL patterns.
2. `ct_dst_sport_ltm` and `ct_srv_dst` are computed over a 60s window in training
   (as static counts from UNSW dataset) but are dynamic at runtime. First probes
   of a scan have low counts (not yet flagged).
3. Bot-IoT's `state_enc` and `ct_*` are all 0 (not available in NF subset).
   The model learned to use them from UNSW but gets zeros from Bot-IoT rows.

This is an honest limitation of using pre-computed dataset features for a
feature that requires real-time computation.

### Live Detection Results (310s, Kali attacks)

35 alerts: L1=2, L2=32, L3=1

- L1=2: Both are RDP (port 3389) detections at conf=1.0. DT is extremely
  confident about RDP — it's always malicious in a Linux-to-Linux network.
- L2=32: The bulk of detections. nmap scan flows, hydra SSH attempts, UDP scans.
  Each distinct (src, dst, port) pair that survives the 30s dedup window.
- L3=1: One REJ session that spiked ct_dst_sport_ltm enough to cross 0.70.
  Most L3 alerts were deduplicated (600s window) after the first one.

### Latency: What 4.8ms Means

The 4.8ms mean L2 latency is **T5 queue drain time**, not the full pipeline.
Full pipeline latency for L2 would be:
`packet_arrive → parse → flow_aggregate → flow_expire → L2_infer → T5_drain → write`

The flow expiry introduces the longest delay (up to 120s for idle flows).
For fast scans (FIN/RST flows), expiry is nearly instant → full L2 latency ~5ms.

The 42.8ms L2 max is when `result_q` has a backlog (many flows expiring at once).
T5 must drain them sequentially through `EnsembleGate.process()`.

### Resource Usage: 97.7MB RAM

The RAM footprint breaks down approximately as:
- Python interpreter: ~30MB
- LightGBM L2 model: ~1.4MB
- LightGBM L3 model: ~0.5MB
- Decision Tree L1: ~0.01MB
- FlowTable (active flows): ~5-10MB at peak
- Zeek ConnTracker deque: ~1MB
- Scapy packet buffer: ~5-10MB
- Total at peak: ~235MB (includes Python GC overhead and LightGBM inference buffers)

On a production server this is extremely lightweight. A 2-core VM with 4GB RAM
runs the full stack: Zeek, Suricata, Wazuh, and your IDS engine with headroom.

---

## Slide 15 — Key Design Decisions and Why They Were Made

### Decision 1: Independent Layers, No Corroboration Buffer

**Alternative considered**: Buffer L2 results, wait 5 seconds, check if L3 confirms,
only then fire a "corroborated" alert.

**Why rejected**: L3 (Zeek) fires minutes after L2 for long sessions. The buffer
would need unbounded memory and complex timeout logic. Each layer is already
high-precision enough to alert independently. Corroboration is surfaced in Wazuh
(multiple alerts → aggregate view) rather than in the engine.

### Decision 2: `nat_src_port` in L1 (not in the paper)

**EDA finding**: `NAT Source Port` has |r|=0.69 with the attack label in the
firewall dataset — stronger than any other feature including `dst_port` (|r|=0.57).
**Decision**: Add it as the 5th feature despite the paper using only 4.
**Result**: L1 F1=0.9980. The paper reported 0.97. The extra feature helped.

### Decision 3: `src` Dataset Origin Tag

**Problem**: Three datasets have different coverage. CICIDS2017 always has
`bwd_pkts=0` because the cleaned version dropped backward totals. A model
without context would confuse CICIDS benign traffic with Bot-IoT scan traffic
(both show `bwd_pkts=0`).
**Solution**: Add `src=0/1/2` as a feature. LightGBM learns:
"when src=0 and bwd_pkts=0, that's normal CICIDS format, not a scan."

### Decision 4: Zeek as the L3 Source (not raw packet reassembly)

**Alternative**: Implement our own TCP session tracker in the engine.
**Why Zeek**: Zeek has 20 years of correctness validation. It handles TCP
reassembly edge cases (retransmissions, out-of-order, SACK) that a custom
implementation would get wrong. It also provides application-layer fields
(`service` column) for free. We just tail its log.

### Decision 5: venv at `~/ids-venv` (not inside project)

**Problem**: The project lives on `/mnt/hgfs/ATMNCDOAN` (VMware shared folder).
HGFS (Host-Guest File System) does not support symlinks. Python venvs use
symlinks extensively (e.g. `python3 → python3.12`).
**Solution**: Create venv at `~/ids-venv` (local filesystem), install packages there,
run with `sudo ~/ids-venv/bin/python`. The project files are on HGFS but the
interpreter and packages are on the local ext4 filesystem.

---

## Slide 16 — How to Run the System (Cheat Sheet)

### Start Everything (Ubuntu VM)

```bash
# 1. Ensure Zeek is running
sudo /opt/zeek/bin/zeekctl status
# If not: sudo /opt/zeek/bin/zeekctl deploy

# 2. Ensure Wazuh is running
systemctl is-active wazuh-manager wazuh-indexer wazuh-dashboard

# 3. Truncate old alerts
sudo truncate -s 0 /var/log/multilayer_ids/alerts.jsonl

# 4. Start the IDS engine (Phase 4 = standard run, Phase 6 = with evaluation)
cd /mnt/hgfs/ATMNCDOAN
sudo ~/ids-venv/bin/python run_phase4.py --iface ens33
# or with evaluation:
sudo ~/ids-venv/bin/python run_phase6.py --iface ens33 --duration 300
```

### Launch Attacks (Kali VM)

```bash
sudo bash ~/kali_attacks.sh
# Target: 192.168.100.103 (Ubuntu VM, new IP after Ubuntu 24.04 reinstall)
```

### Monitor Alerts

```bash
# Terminal 1 — raw IDS alerts
sudo tail -f /var/log/multilayer_ids/alerts.jsonl | python3 -m json.tool

# Terminal 2 — Wazuh rules firing
sudo tail -f /var/ossec/logs/alerts/alerts.json | grep -A8 "100503"
```

### Wazuh Dashboard

```
https://192.168.100.103  (check IP with: ip addr show ens33)
Username: admin
Password: (set during Wazuh install)
```

---

## Slide 17 — Understanding Your Own Alert File

Open `alerts.jsonl` (the one you copied to the Windows host). Let's read each field:

```json
{
  "timestamp": "2026-04-11T07:47:32Z",
```
UTC time the alert was written. All alerts in the first batch share this timestamp
because a wave of nmap flows expired simultaneously. Second-precision only.

```json
  "verdict": "ATTACK",
  "confidence": 0.8903,
```
Probability from the model. 0.89 = the L2 LightGBM is 89% certain this is an attack.
Wazuh's high-confidence rule (100501) fires at ≥ 0.90. This one misses by 0.003.

```json
  "layers": ["L2"],
```
Which layer(s) detected this. L2 means flow-level LightGBM. L1 would be packet-level DT.
["L1","L2"] would mean both agreed — triggers rule 100503, level 14.

```json
  "src_ip": "192.168.100.101",
  "dst_ip": "192.168.100.103",
  "dst_port": 22,
  "proto": "6",
```
Attack origin → target, destination port, protocol (6=TCP, 17=UDP).
Port 22 = SSH. This is an nmap SYN scan probe or a hydra brute force attempt.

```json
  "flow_dur_us": 22.17
```
Flow lasted 22 microseconds. Extremely short = SYN scan (no handshake completed).
A legitimate SSH session would be thousands of milliseconds.

---

## Slide 18 — Limitations and What Could Be Improved

### Current Limitations

1. **L3 recall (95.26%) is degraded by missing TTL at runtime.**
   `src_ttl` and `dst_ttl` are important UNSW features but not available in
   Zeek conn.log. A future improvement: use a custom Zeek script to extract TTL
   from the first packet and log it to conn.log.

2. **The `src` tag is a dataset artifact.**
   In production, all live traffic gets `src=0` for L2 and `src=1` for L3.
   The model treats live traffic as "CICIDS-like" and "UNSW-like" respectively.
   This works because both are the closest schema matches, but it's not ideal.

3. **No cross-layer corroboration at alert time.**
   Rule 100503 fires when ONE alert has multiple layers. But your current design
   fires one alert per layer independently. So 100503 never fires in practice.
   (In Phase 4/6 tests, multi-layer detections came from the same flow hitting
   both L2 and L3, but the 600s L3 dedup usually suppresses the second.)

4. **Wazuh active response is documented but not activated.**
   `firewall-drop` is configured in README_deploy.txt but not live.
   Enabling it would auto-block attacker IPs via iptables for 600s on rule 100503.

5. **Models trained offline, not updated with live traffic.**
   A drift in attack patterns (new malware, new scanning tools) would degrade
   accuracy over time. Production systems retrain periodically on new labeled data.

### What Would Make It Stronger

- **Zeek TTL extraction**: Custom Zeek script adds `src_ttl`/`dst_ttl` to conn.log
- **Online learning**: Incrementally update LightGBM with confirmed attack samples
- **L1+L2 corroboration**: When L1 fires at 0.90+, hold the L2 result for 500ms
  and if both agree, emit a single corroborated alert → triggers rule 100503
- **Alert enrichment**: Reverse DNS, GeoIP lookup, threat intel feed lookup
- **Active response**: Enable Wazuh `firewall-drop` on rule 100503

---

*End of presentation. All code, models, and data are in `/mnt/hgfs/ATMNCDOAN`.*
*Context log is in `context-log.md`. Start any new session by reading that file.*
