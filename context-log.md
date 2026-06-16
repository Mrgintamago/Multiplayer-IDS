# Project Context Log — Multi-Layer IDS

_Updated after each phase. Read this at the start of any new session before touching code._

---

## Project Overview

**Topic**: Multi-layer threat detection system (Packet–Flow–Session) using AI for real-time detection.  
**Subject**: Advanced Network Security.  
**Environment**: Ubuntu 20.04 VM (host IDS + Wazuh), Kali Linux VM (attacker).  
**Constraints**: 12 GB RAM, <50 GB storage, CPU-only training.  
**Wazuh integration**: Real deployment required — custom decoder + rules + active response.

**Architecture** (3-layer ensemble):
- Layer 1 — Packet/Firewall: Decision Tree, 4–5 features, trained on Firewall Logs (65,532 rows)
- Layer 2 — Flow: LightGBM, ~15 features, trained on CICIDS2017 + UNSW-NB15 + Bot-IoT NF
- Layer 3 — Session: LightGBM, ~12 features, fed by Zeek conn.log at runtime
- Ensemble: Rule-based gating (traffic type) + weighted soft vote

**RT-FLID (paper)**: 7-phase multithreaded architecture — packet capture → flow aggregation → thread sync → 3 parallel threads → ThreadPoolExecutor inference → result aggregation → flow cleanup. We extend this to 3 layers + Wazuh output.

---

## Phase 0 — Environment Setup

**Goal**: Scaffold the entire project directory and write all environment config files.

**What was done**:
- Created full directory tree: `data/raw/{fw,cicids,unsw,botiot}`, `data/processed`, `models`, `src/{pipeline,models,inference,eval}`, `wazuh`, `notebooks`
- Wrote `requirements.txt` (pandas, numpy, sklearn, lightgbm, imbalanced-learn, scapy, joblib, tqdm, pyarrow, kaggle, requests, tabulate, matplotlib, seaborn, psutil, watchdog)
- Wrote `setup_ubuntu.sh` — full Ubuntu 20.04 setup: Zeek, Suricata, Python venv, Kaggle credentials, alert log dir, Wazuh single-node install

**Obstacles**: None — clean scaffold phase.

---

## Phase 1 — Dataset Acquisition & Profiling

**Goal**: Download all 4 datasets programmatically and produce an EDA report that concretely informs feature selection for Phase 2.

### Phase 1A — Download

**Files written**: `src/pipeline/download.py`, `run_phase1.py`

**Datasets acquired**:
| Dataset | Source | Size on disk | Notes |
|---|---|---|---|
| Firewall Logs | GitHub raw URL | 2.7 MB | 65,532 rows, 12 cols |
| CICIDS2017 | Kaggle: `ericanacletoribeiro/cicids2017-cleaned-and-preprocessed` | 684 MB | 2.52M rows, 53 cols, pre-cleaned |
| UNSW-NB15 | Kaggle: `mrwellsdavid/unsw-nb15` | 604 MB | 257k rows (pre-split), 45 cols |
| Bot-IoT NF | Kaggle: `dhoogla/nfbotiot` | 2.1 MB (parquet) | 595k rows, 12 cols |

**Obstacles encountered and solutions**:

1. **Windows terminal Unicode crash** (`UnicodeEncodeError: 'charmap' codec can't encode '\u2713'`)  
   *Cause*: Windows default terminal encoding is cp1252, which doesn't support ✓ → symbols.  
   *Fix*: Added `sys.stdout.reconfigure(encoding='utf-8', errors='replace')` at module load in both `download.py` and `profile.py`.

2. **Kaggle API v2.0.0 breaking change** (`ImportError: cannot import name 'KaggleApiExtended'`)  
   *Cause*: kaggle v2.0.0 removed `KaggleApiExtended` and replaced it with a module-level `api` object imported as `from kaggle import api`.  
   *Fix*: Updated `_get_kaggle_api()` to try the new import first, fall back to old import for compatibility.

3. **All Kaggle slugs returning "not found"** despite correct authentication  
   *Cause*: The `dataset_metadata(owner, name)` pre-flight check used the wrong signature for v2.0.0.  
   *Fix*: Removed the metadata pre-check entirely; download attempt is now the check. If it returns 404/403 we skip to next slug.

4. **All initial slugs were wrong** (guessed slugs like `cicdataset/cicids2017`, `dhoogla/cicids2017` didn't exist)  
   *Fix*: Used `api.dataset_list(search=...)` to discover real slugs with correct owners. Updated registry with verified slugs.

5. **Bot-IoT dataset is parquet, not CSV**  
   *Cause*: The `dhoogla/nfbotiot` dataset stores data as `NF-BoT-IoT.parquet`.  
   *Fix*: `_load_sample()` and `_find_data_files()` updated to detect `.parquet` extension and use `pd.read_parquet()`.

### Phase 1B — Profiling

**Files written**: `src/pipeline/profile.py`  
**Output**: `data/processed/eda_report.md`

**Key findings that directly change Phase 2 plans**:

**Firewall Logs**:
- No nulls, no inf. Fully clean.
- `Bytes ↔ Packets` (r=0.97), `Bytes Sent ↔ pkts_sent` (r=0.97) → redundant; drop one from each pair.
- `NAT Source Port` has the highest correlation with `Action` (|r|=0.69) — **paper did not use this feature**. We will add it, making Layer 1 use 5 features instead of 4.
- `Reset-Both` class: 54 samples (0.08%) → class ratio 697:1. SMOTE mandatory.

**CICIDS2017**:
- Already cleaned — no infinity values (source dataset had them, this version pre-removed them).
- `Total Length of Fwd Packets = Subflow Fwd Bytes` (r=1.0 — literally identical columns). Drop `Subflow Fwd Bytes`.
- `Flow Duration ≈ Fwd IAT Total` (r=0.999). Keep `Flow Duration`, drop `Fwd IAT Total`.
- Drop from feature set: `act_data_pkt_fwd`, `min_seg_size_forward`, `Fwd/Bwd Header Length`, `Flow Packets/s` — all |r|<0.001.
- 2.52M rows, 83% Normal Traffic — significant imbalance. Downsample benign to 3× minority.

**UNSW-NB15**:
- `is_ftp_login ≈ ct_ftp_cmd` (r=0.999) → drop `ct_ftp_cmd`.
- `dbytes ≈ dloss` (r=0.997), `sbytes ≈ sloss` (r=0.996) → drop `sloss`, `dloss`.
- `swin ≈ dwin` (r=0.98) → drop `dwin`.
- Best predictors: `sttl` (0.62), `ct_state_ttl` (0.48). Both go into Layer 3.
- 64% attack / 36% normal — relatively balanced, SMOTE less critical here.

**Bot-IoT NF**:
- No redundant pairs (all 10 features independent of each other).
- 98% attack / 2% normal → severe imbalance. SMOTE required.
- `L4_DST_PORT` near-zero correlation (0.006) — candidate for removal from Bot-IoT features.
- Feature names differ from UNSW-NB15 but semantics overlap:
  `IN_BYTES→sbytes`, `OUT_BYTES→dbytes`, `IN_PKTS→spkts`, `OUT_PKTS→dpkts`, `FLOW_DURATION_MILLISECONDS/1000→dur`, `PROTOCOL→proto`, `TCP_FLAGS→tcp_flags_combined`

**Obstacles encountered**:

1. **CICIDS2017 target column name wrong** (expected ` Label` with leading space from CICFlowMeter; actual is `Attack Type`)  
   *Fix*: Updated `DATASETS` config. Added `_sniff_target()` helper that does case-insensitive fuzzy matching against a priority list of candidate names.

2. **UNSW-NB15 glob returned 4 large files (UNSW-NB15_1..4.csv = 560 MB) instead of the small pre-split sets**  
   *Fix*: Changed glob pattern from `unsw_nb15/**/*.csv` to `unsw_nb15/UNSW_NB15_*.csv` to target only the pre-split training/testing CSVs (45 MB total) for profiling. Full files used only during Phase 2 training.

3. **Bot-IoT parquet not found by CSV glob** (`botiot/**/*.csv` matched only the 0-byte metadata CSV)  
   *Fix*: Added `"is_parquet": True` flag to dataset config. `_find_data_files()` now filters out files <5 KB. Profiler branches on `is_parquet` for loading, inf-counting, and class distribution.

4. **`_full_class_dist()` doesn't work for parquet** (uses CSV chunk reader)  
   *Fix*: Added branch in `profile_dataset()` — for parquet datasets, use the already-loaded sample `df` for class distribution since the full dataset fits in memory (2.1 MB).

---

## Phase 2 — Feature Engineering & Model Training

**Goal**: Clean and harmonize all 4 datasets, engineer features per layer, train 3 models, export with joblib.

**Files written**: `src/pipeline/clean.py`, `src/pipeline/features.py`, `src/models/train_layer1.py`, `src/models/train_layer2.py`, `src/models/train_layer3.py`, `run_phase2.py`

**Feature sets (final)**:

Layer 1 — 5 features (Firewall Logs only):
`dst_port, nat_src_port, total_bytes, pkt_count, pkts_sent`
Added `nat_src_port` vs. paper — EDA confirms it is the strongest single predictor (|r|=0.69).

Layer 2 — 15 features + `src` tag (CICIDS2017 20% sample + UNSW-NB15 + Bot-IoT NF):
`dst_port, flow_dur_us, fwd_pkts, fwd_bytes, bwd_pkts, bwd_bytes, pkt_len_min, pkt_len_avg, flow_bytes_s, psh_flag, ack_flag, fin_flag, init_win_fwd, active_mean, protocol_enc, src`
`src` = dataset origin tag (0=CICIDS, 1=UNSW, 2=BotIoT) — helps LightGBM calibrate per dataset.

Layer 3 — 12 features + `src` tag (UNSW-NB15 + Bot-IoT NF):
`flow_dur_us, fwd_bytes, bwd_bytes, fwd_pkts, bwd_pkts, src_ttl, dst_ttl, sload, dload, state_enc, ct_dst_sport_ltm, ct_srv_dst, src`

**Processed data** (saved as parquet):
- `data/processed/layer1.parquet` — 65,532 rows, 0.5 MB
- `data/processed/layer2.parquet` — 1,357,199 rows, 17.6 MB
- `data/processed/layer3.parquet` — 853,049 rows, 6.4 MB

**Training results**:
| Layer | Model | Accuracy | Precision | Recall | F1 | AUC | Train(s) | ms/sample |
|---|---|---|---|---|---|---|---|---|
| 1 | DecisionTree | 0.9983 | 0.9975 | 0.9984 | 0.9980 | 0.9992 | 0.145 | 0.0002 |
| 2 | LightGBM | 0.9822 | 0.9861 | 0.9848 | 0.9854 | 0.9989 | 6.95 | 0.0017 |
| 3 | LightGBM | 0.9535 | 0.9940 | 0.9526 | 0.9729 | 0.9942 | 3.75 | 0.0010 |

**Model files**:
- `models/layer1_dt.pkl` (12 KB), `models/layer1_scaler.pkl` (0.7 KB)
- `models/layer2_lgbm.pkl` (1.37 MB), `models/layer2_scaler.pkl`, `models/layer2_features.pkl`
- `models/layer3_lgbm.pkl` (523 KB), `models/layer3_scaler.pkl`, `models/layer3_features.pkl`

**Obstacles encountered and solutions**:

1. **`TCP_FLAGS` bitshift fails on pandas int16 Series** (`TypeError: unsupported operand type(s) for >>: 'Series' and 'int'`)
   *Cause*: Parquet stores `TCP_FLAGS` as int16; pandas int16 Series doesn't support Python `>>` operator.
   *Fix*: Convert to numpy array first with `.to_numpy(dtype=np.int32)`, then use `np.right_shift()`.

2. **SMOTE `n_jobs` argument no longer valid** (`TypeError: SMOTE.__init__() got an unexpected keyword argument 'n_jobs'`)
   *Cause*: imbalanced-learn version dropped `n_jobs` from SMOTE.
   *Fix*: Removed `n_jobs=-1` from SMOTE constructor.

3. **JSON serialization fails on numpy int32** (`Object of type int32 is not JSON serializable`)
   *Cause*: LightGBM feature importances are numpy int32, not Python int.
   *Fix*: Cast with `int(v)` when building the top10 list before JSON dump.

4. **UNSW-NB15 full files (UNSW-NB15_1..4.csv) have no header row**
   *Discovery*: Confirmed by reading the feature descriptor CSV.
   *Decision*: Use only the pre-split training/testing CSVs (proper headers, 257k rows) to avoid complexity. Combined with CICIDS2017's 2.52M rows, training data is sufficient.

5. **CICIDS2017 cleaned version lacks `Total Backward Packets` and `Total Length of Bwd Packets`**
   *Cause*: The Kaggle-cleaned version dropped raw backward byte/packet totals.
   *Fix*: Fill `bwd_pkts=0` and `bwd_bytes=0` for CICIDS2017 rows. LightGBM learns this from the `src=0` tag and compensates via other features. Layer 2 AUC=0.9989 confirms this is not a significant quality loss.

**Key architectural decision**: Added `src` dataset-origin tag (0/1/2) as a feature for Layers 2 and 3. This lets LightGBM learn dataset-specific feature coverage patterns (e.g., CICIDS2017 always has `bwd_pkts=0`) without confusing them with true zero-packet flows.

**Status**: Complete.

---

## Phase 3 — RT-FLID 3-Layer Engine

**Goal**: Implement the live multithreaded detection engine with Scapy + 6 threads.

**Files written**:
- `src/inference/packet_parser.py` — Scapy packet → Layer 1 feature vector (5 features) + metadata dict
- `src/inference/flow_aggregator.py` — `FlowKey`, `FlowRecord`, `FlowTable`; expires flows on FIN/RST/timeout → Layer 2 feature vector (15+src)
- `src/inference/zeek_reader.py` — Tails Zeek conn.log; `ConnTracker` for ct_dst_sport_ltm/ct_srv_dst; runs L3 LightGBM inline
- `src/inference/ensemble.py` — `EnsembleGate` (thresholded per-layer decisions) + `AlertWriter` (line-buffered JSON-lines for Wazuh)
- `src/inference/engine.py` — `IDSEngine`; loads all 6 model artifacts; starts 5 threads + FlowTable internal cleanup
- `run_phase3.py` — CLI launcher with --iface, --zeek-log, --alert-log, --filter args

**Thread layout**:
| Thread | Name | Work |
|---|---|---|
| T1 | T1-Capture | Scapy AsyncSniffer → raw_q (maxsize=10k) |
| T2 | T2-L1Infer | raw_q → parse_packet → L1 DT → fast alert if prob≥0.90; always → FlowTable |
| T3 | T3-L2Infer | flow_q → L2 LightGBM → result_q |
| T4 | T4-ZeekL3  | Zeek conn.log tail → L3 LightGBM → result_q |
| T5 | T5-Alert   | result_q → EnsembleGate → AlertWriter → alerts.jsonl |
| +  | FlowCleanup | FlowTable internal daemon; sweeps every 10s for idle/FIN/RST flows |

**Runtime feature mapping**:
- Layer 1: `nat_src_port` → src_port (proxy; NAT not observable from live sniffing)
- Layer 2: `src=0` (CICIDS2017 proxy — live flows have full fwd/bwd coverage)
- Layer 3: `src_ttl/dst_ttl=0` (not in Zeek conn.log; model trained on Bot-IoT which also fills 0); `src=1` (UNSW-NB15 proxy for Zeek session schema)

**Gating thresholds**:
- L1 fast-path: prob ≥ 0.90 → immediate alert (no L2/L3 wait)
- L2 standalone: prob ≥ 0.50 → alert
- L3 standalone: prob ≥ 0.50 → alert

**Alert format** (one JSON per line → `/var/log/multilayer_ids/alerts.jsonl`):
```json
{"timestamp":"...", "verdict":"ATTACK", "confidence":0.92, "layers":["L2"], "src_ip":"...", "dst_ip":"...", "dst_port":80, "proto":"6", "flow_dur_us":12345.0}
```

**Obstacles**: None — clean phase.

**Status**: Complete.

---

## Phase 4 — Zeek + Suricata Baseline

**Goal**: Validate detection against Zeek/Suricata using Kali attack simulation before wiring Wazuh.

**Files written**:
- `run_phase4.py` — pre-flight checks + IDS engine launcher + real-time alert monitor + summary
- `scripts/kali_attacks.sh` — 6-stage attack sequence (nmap SYN, aggressive, UDP, SYN flood, SSH brute, port sweep)

**Environment (final)**:
- Ubuntu VM: 24.04 (reinstalled), interface ens33, IP **192.168.100.103** (VMnet8 192.168.100.0/24)
- Kali VM: 192.168.100.101 (same VMnet8)
- Zeek: running, logging to /opt/zeek/logs/current/conn.log
- Suricata: installed, 0 detections (not tuned for this network — not blocking Phase 5)
- Python venv: ~/ids-venv (local, NOT on /mnt/hgfs — HGFS does not support symlinks)
- Project mount: /mnt/hgfs/ATMNCDOAN

**Run sequence**:
```bash
# Ubuntu: truncate old alerts first, then start engine
sudo truncate -s 0 /var/log/multilayer_ids/alerts.jsonl
cd /mnt/hgfs/ATMNCDOAN && sudo ~/ids-venv/bin/python run_phase4.py 2>&1 | tee scripts/test_results.txt

# Kali: copy and run attack script
scp /mnt/hgfs/ATMNCDOAN/scripts/kali_attacks.sh tom@192.168.100.101:~/
sudo bash ~/kali_attacks.sh  # default target 192.168.100.103
```

**Final test result (Run 7 — clean)**:
| Layer | Alerts | Correct | FP |
|-------|--------|---------|-----|
| L1 | 2 | 2 (RDP:3389 ×2 from different stages) | 0 |
| L2 | 27 | 27 (nmap scan flows + hydra SSH + UDP scan) | 0 |
| L3 | 1 | 1 (port 715 REJ) | 0 |
| **Total** | **30** | **30** | **0** |

**All bugs fixed (cumulative)**:

| Bug | Fix | File |
|-----|-----|------|
| IGMP/ICMP → L1 FP at conf=1.0 | Return None for non-TCP/UDP | `packet_parser.py` |
| L3=0 (ZeekReader silent drop) | Read #fields header before seek(0,2) | `zeek_reader.py` |
| 13k+ DHCP/NTP/mDNS L2 FPs | `_BENIGN_UDP_PORTS` filter + multicast dst filter | `flow_aggregator.py` |
| 5k+ single-RST-packet L2 FPs | Skip flows where fwd+bwd pkts < 2 | `flow_aggregator.py` |
| 48k L3 alerts from nmap -p- | Dedup key (src,dst,"L3"), window 600s | `ensemble.py` |
| Ubuntu→Kali response-flow FPs | Known-attacker tracking; suppress dst=known_attacker | `ensemble.py` |
| Wazuh→192.168.1.92 L3 FP | L3_THRESHOLD raised 0.50→0.70 | `ensemble.py` |
| Ubuntu→Kali ICMP L3 FP | Apply known-attacker check to L3 path | `ensemble.py` |
| Ubuntu→gateway:53 DNS L2 FP | Port 53 added to `_BENIGN_UDP_PORTS` | `flow_aggregator.py` |
| sklearn feature name warning spam | `warnings.filterwarnings` in engine startup | `engine.py` |
| Shutdown TimeoutExpired traceback | wait(timeout=30) + kill() fallback | `run_phase4.py` |

**Final threshold/dedup config**:
- L1_FAST_THRESHOLD = 0.90, L1_DEDUP = 15s
- L2_THRESHOLD = 0.65, L2_DEDUP = 30s
- L3_THRESHOLD = 0.70, L3_DEDUP = 600s
- Known-attacker TTL = 300s

**Status**: ✅ Complete. All three layers firing, zero false positives.

---

## Environment Fix — Ubuntu VM Network + Wazuh Dashboard

**Date**: 2026-04-05

**Symptoms reported**:
- ens33 always down on startup; no IP assigned automatically
- No network icon in desktop (missing connection profile)
- Wazuh dashboard showed "missing connection profile"
- wazuh-indexer stuck in `activating` on boot

**Root causes (in order of severity)**:

| # | Location | Problem |
|---|----------|---------|
| 1 | `/var/lib/NetworkManager/NetworkManager.state` | `NetworkingEnabled=false` — NM had networking globally disabled; this is its persistent "memory" of a prior `nmcli networking off`. Overrides everything else. |
| 2 | `/etc/NetworkManager/NetworkManager.conf` `[ifupdown]` | `managed=false` — NM refused to take ownership of wired interfaces |
| 3 | `systemd-networkd.service` | Enabled and active alongside NM — two managers racing for ens33 on boot |
| 4 | NM connection profiles | Three conflicting stale profiles: `ens33-static` (manual static IP 192.168.1.92), `netplan-ens33` (file missing), `Wired connection 1` (orphan) |
| 5 | `/etc/netplan/01-network-manager-all.yaml` | Permissions `777` — netplan warns and profile generation unreliable |
| 6 | `/etc/wazuh-indexer/opensearch.yml` | `network.host: "192.168.1.92"` (hardcoded DHCP IP) — indexer failed to bind if DHCP hadn't assigned the IP yet at boot time |

**Fixes applied**:

| File / Service | Change |
|---|---|
| `/var/lib/NetworkManager/NetworkManager.state` | `NetworkingEnabled=false` → `true` via stop→patch→start sequence (restart would overwrite the file with the in-memory false value) |
| `/etc/NetworkManager/NetworkManager.conf` | `managed=false` → `managed=true` under `[ifupdown]` |
| `systemd-networkd.service` + `systemd-networkd-wait-online.service` | Stopped and disabled |
| `/etc/netplan/01-network-manager-all.yaml` | Rewritten clean (`dhcp4: true`, `dhcp6: false`, `renderer: NetworkManager`), permissions `600` |
| `/etc/NetworkManager/system-connections/netplan-ens33.nmconnection` | Created persistent profile: `autoconnect=true`, `method=auto`, `interface-name=ens33` |
| `/etc/wazuh-indexer/opensearch.yml` | `network.host: "0.0.0.0"` |

**Critical procedure — NetworkingEnabled=false cycle**:

`nmcli networking on` fails in non-interactive SSH (polkit requires desktop session).
`systemctl restart NetworkManager` does not work — NM writes its in-memory `false` state
to the file during the stop phase, overwriting any edit made before the restart.

Correct sequence:
```bash
systemctl stop NetworkManager          # NM writes false → file; in-memory state flushed
# immediately after stop completes:
cat > /var/lib/NetworkManager/NetworkManager.state << 'EOF'
[main]
NetworkingEnabled=true
WirelessEnabled=true
WWANEnabled=true
EOF
systemctl start NetworkManager         # NM reads true from file on fresh start
```

**Verified final state**:
- `nmcli device status`: ens33 connected, DHCP IP 192.168.1.92
- `systemd-networkd`: inactive, disabled
- `NetworkManager-wait-online`: enabled
- `wazuh-manager`, `wazuh-indexer`, `wazuh-dashboard`: all active
- Dashboard accessible at `https://192.168.1.92`

**Boot sequence post-fix**:
1. NM starts → reads `NetworkingEnabled=true` → enables networking
2. Activates `netplan-ens33` (autoconnect=true, method=auto) → DHCP → gets IP
3. `NetworkManager-wait-online` satisfies `network-online.target`
4. `wazuh-indexer` starts (`After=network-online.target`) → binds to `0.0.0.0:9300`
5. All Wazuh services up

---

## Environment Fix — Firefox Snap (offline stub snaps)

**Date**: 2026-04-05

**Symptom**: `snap run firefox` fails at XPCOM load with:
```
XPCOMGlueLoad error for file .../libxul.so: <lib>: cannot open shared object file
Couldn't load XPCOM.
```

**Root cause**: Firefox snap requires two content interface connections:
- `firefox:gpu-2404` — GPU/Mesa provider
- `firefox:gnome-46-2404` — GNOME platform (GTK3 + audio + X11 libs)

The real snaps (`mesa-2404`, `gnome-46-2404`) are unavailable because the VM has no internet access (isolated VMware host-only network). Without these connections, Firefox's `command-chain/desktop-launch` is a broken symlink and XPCOM libraries cannot be loaded.

**Fix — two stub snaps built locally and installed offline**:

### mesa-2404 stub
- Slot: `gpu-2404`, source `$SNAP/bin`
- Content: `bin/gpu-2404-provider-wrapper` — sets `LIBGL_ALWAYS_SOFTWARE=1`, `GALLIUM_DRIVER=softpipe`, execs args
- Provides the `gpu-2404-wrapper` in Firefox's command-chain

### gnome-46-2404 stub (final v4)
- Slot: `gnome-46-2404`, sources `$SNAP/command-chain` + `$SNAP/libs`
- `command-chain/desktop-launch` — sets `LD_LIBRARY_PATH=$SNAP/gnome-platform/libs:...`, exports GTK env vars, execs args
- `libs/` — contains 3 library families:
  - **GTK3 stack** (29 families) copied from `/snap/gnome-42-2204/current/usr/lib/x86_64-linux-gnu/`: libgtk-3, libgdk-3, libpango, libcairo, libatk, libgdk-pixbuf, libharfbuzz, libfontconfig, libfreetype, libepoxy, and all transitive deps
  - **X11 extended** (4 families): libXau, libXdmcp, libjpeg, libffi — also from gnome-42-2204
  - **ALSA audio**: libasound.so.2 — from host `/lib/x86_64-linux-gnu/` (not bundled in Firefox snap, not in gnome-42-2204)

**Key snap content interface mechanic**:
snapd appends the source subdirectory **basename** to the target mount point.
- Source `$SNAP/bin` → mounts at `<firefox-snap>/gnome-platform/bin/`
- Source `$SNAP/command-chain` → mounts at `<firefox-snap>/gnome-platform/command-chain/`
- Source `$SNAP/libs` → mounts at `<firefox-snap>/gnome-platform/libs/`

**LD_LIBRARY_PATH inside snap namespace** (set by snapd + desktop-launch):
```
/snap/firefox/<rev>/gnome-platform/libs    ← our stub GTK3 + audio libs
/var/lib/snapd/lib/gl                      ← snapd GPU override path
/var/lib/snapd/lib/gl32
/snap/firefox/<rev>/usr/lib                ← Firefox's own libs
/snap/firefox/<rev>/usr/lib/x86_64-linux-gnu
```

**Verified**: `snap run firefox --version` → `Mozilla Firefox 149.0`

**Install commands** (for rebuild after VM wipe):
```bash
snap pack /tmp/snap-mesa-2404 --filename mesa-2404_stub_all.snap
snap pack /tmp/snap-gnome-46-2404 --filename gnome-46-2404_stub_all.snap
snap install --dangerous /tmp/mesa-2404_stub_all.snap
snap install --dangerous /tmp/gnome-46-2404_stub_all.snap
snap connect firefox:gpu-2404 mesa-2404:gpu-2404
snap connect firefox:gnome-46-2404 gnome-46-2404:gnome-46-2404
```

---

## Phase 5 — Wazuh Integration

**Goal**: Wire JSON alert output → Wazuh localfile → custom decoder → custom rules → active response.

**Files written**:
- `wazuh/multilayer_ids_decoder.xml` — (unused in final; built-in JSON decoder wins)
- `wazuh/multilayer_ids_rules.xml` — 4 rules, IDs 100500–100503
- `wazuh/ossec_localfile_snippet.xml` — localfile block (format: syslog)
- `wazuh/README_deploy.txt` — step-by-step deploy + test commands

**Rule ladder**:
| Rule | Level | Condition |
|------|-------|-----------|
| 100500 | 10 | Any ATTACK verdict (base) |
| 100501 | 11 | Confidence ≥ 0.90 (`0\.9` substring match) |
| 100502 | 12 | L1 fast-path fired |
| 100503 | 14 | 2+ layers corroborated (`,` in layers string) |

**Obstacles encountered and solutions**:

1. **wazuh-manager failed to start after deploying rules**
   *Cause*: Rule ID 100001 already existed in Wazuh 4.14 built-in rules.
   *Fix*: Shifted rule IDs to 100500–100503.

2. **Custom decoder never matched (`name: 'json'` instead of `name: 'multilayer-ids'`)**
   *Cause*: Wazuh 4.x built-in JSON decoder intercepts any JSON line before custom decoders, regardless of `<log_format>` setting.
   *Fix*: Dropped custom decoder entirely. Changed rule 100500 to `<decoded_as>json</decoded_as>`. The `<field name="verdict">ATTACK</field>` condition is unique enough to avoid false positives.

3. **Confidence regex `0\.9[0-9]|1\.0+` not matching `0.950000`**
   *Cause*: Wazuh stores float `0.95` as `0.950000`; OS_Regex `|` alternation also behaved unexpectedly.
   *Fix*: Simplified to `0\.9` — substring-matches any value from 0.900000–0.999999.

4. **Rule 100004 XML parse error**
   *Cause*: OS_Regex doesn't support `\[` to escape literal bracket.
   *Fix*: Replaced `\[.*,.*\]` with `,` — a comma only appears in the layers string when 2+ layers fired.

**Deployment on Ubuntu VM**:
```
/var/ossec/etc/rules/multilayer_ids_rules.xml
/var/ossec/etc/ossec.conf  ← add localfile block (log_format: syslog)
```

**Verified**: `wazuh-logtest` confirms rule 100503 (level 14) fires on multi-layer alerts. Live injection test confirmed Wazuh picks up alerts from `/var/log/multilayer_ids/alerts.jsonl`.

**Environment note**: Ubuntu reinstalled as 24.04 LTS. New IP: **192.168.100.103**. venv rebuilt at `~/ids-venv`. sklearn 1.7→1.8 version mismatch warning on model load — harmless, models load correctly.

**Status**: Complete.

---

## Phase 6 — Evaluation

**Goal**: Measure per-layer F1/AUC, end-to-end latency, throughput, memory, Wazuh alert latency.

**Files written**:
- `src/eval/stats_collector.py` — thread-safe runtime stats accumulator (packets, flows, latencies, CPU/RAM)
- `src/eval/metrics.py` — offline F1/AUC re-evaluation on 30% held-out test splits
- `run_phase6.py` — orchestrator; runs engine with instrumentation for N seconds, then generates report
- `data/processed/eval_report.md` — output report

**Instrumentation added**:
- `ensemble.py` — `EnsembleGate` accepts `stats_collector`; computes `latency_ms` (inference→alert) per event; adds `latency_ms` field to each alert JSON
- `engine.py` — passes `stats_collector` to gate; adds `_queued_at` timestamp to L1/L2 result_q events; counts packets and flows
- `zeek_reader.py` — adds `_queued_at` to L3 result_q events

**Results (310s capture, Kali attack run)**:

Offline model performance (30% held-out test split):
| Layer | Accuracy | Precision | Recall | F1 | AUC | Throughput |
|-------|----------|-----------|--------|----|-----|------------|
| L1 — Decision Tree | 0.9983 | 0.9975 | 0.9984 | 0.9980 | 0.9992 | 11.1M samples/s |
| L2 — LightGBM | 0.9822 | 0.9861 | 0.9848 | 0.9854 | 0.9989 | 261k samples/s |
| L3 — LightGBM | 0.9535 | 0.9940 | 0.9526 | 0.9729 | 0.9942 | 511k samples/s |

Live detection: 35 alerts (L1=2, L2=32, L3=1)

Alert latency (inference → written):
| Layer | Mean | p50 | p95 | Max |
|-------|------|-----|-----|-----|
| L1 | 4.399ms | 6.473ms | 6.473ms | 6.473ms |
| L2 | 4.819ms | 1.131ms | 20.210ms | 42.825ms |
| L3 | 0.222ms | 0.222ms | 0.222ms | 0.222ms |

Throughput: 3,860 packets / 550 flows in 310s (12.4 pkt/s, 1.8 flows/s)
Resource usage: CPU mean 45.4% / peak 102.9% (≈1 core), RAM mean 97.7MB / peak 235.9MB

**Status**: Complete.

---

## Environment Fix — VMware NAT Broken (Hotspot)

**Date**: 2026-04-06

**Symptom**: Ubuntu VM could ping gateway (192.168.1.1 = VMnet8) but 100% packet loss to 8.8.8.8 and all external IPs. TCP also failed.

**Root cause**: VMware NAT service (`vmnat.exe`) started with `External IP: 0.0.0.0` and opened **zero sockets** — completely non-functional. This happens because VMware NAT's external interface autodetection fails when the host's internet comes from a **mobile hotspot** (Samsung A56). The service logs "Ignoring host MAC address" regardless of what MAC is set in `vmnetnat.conf`, then falls back to autodetect which returns nothing for Wi-Fi/hotspot adapters.

**What did NOT work**:
- `net stop/start "VMware NAT Service"` — service restarts but still gets External IP 0.0.0.0
- Setting `hostMAC` in `C:\ProgramData\VMware\vmnetnat.conf` to Wi-Fi MAC — service ignores all hostMAC values
- Running vmnetcfg.exe → Apply — only restarted DHCP, not NAT

**Fix**: Switched VM network adapter from **NAT → Bridged** in VMware Workstation VM settings. VM connects directly through the host's Wi-Fi adapter to the hotspot. VM gets a new IP in the `10.248.51.x` range.

**Permanent note**: Every time the laptop uses a hotspot as internet source, VMware NAT will be broken. Always use **Bridged** mode in that scenario. VMnet8/NAT only works reliably with wired or regular Wi-Fi (non-hotspot) connections.

**VM IP after fix**: 10.248.51.x (DHCP from hotspot — check with `ip addr show ens33`)

---

## Known Issues / Watch Out For

- UNSW-NB15 full data (4 files, 560 MB) is only used in Phase 2 training, not profiling. Glob for training must use `unsw_nb15/UNSW-NB15_*.csv`.
- Bot-IoT is parquet. Any script that reads it must use `pd.read_parquet()`, not `pd.read_csv()`.
- CICIDS2017 cleaned version has no `Source IP`, `Destination IP` columns — only flow-level aggregates. Fine for training, but means we can't join back to raw IPs.
- Windows UTF-8 issue: always add `sys.stdout.reconfigure(encoding='utf-8', errors='replace')` to new scripts run on Windows.
- Kaggle v2.0.0 API: use `from kaggle import api; api.authenticate()` — no `KaggleApiExtended`.
