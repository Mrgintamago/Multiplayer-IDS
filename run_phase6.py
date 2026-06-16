"""
run_phase6.py — Phase 6: Evaluation.

Runs the IDS engine with instrumentation, samples CPU/RAM, then on exit
evaluates all three models on held-out test splits and writes a full
evaluation report to data/processed/eval_report.md.

Usage (on Ubuntu VM, run as root):
    cd /mnt/hgfs/ATMNCDOAN
    sudo ~/ids-venv/bin/python run_phase6.py
    sudo ~/ids-venv/bin/python run_phase6.py --iface ens33 --duration 300

Then launch attacks from Kali:
    sudo bash ~/kali_attacks.sh

Press Ctrl+C (or let --duration expire) to stop and generate the report.
"""

import argparse
import sys
import threading
import time
from pathlib import Path

if sys.stdout.encoding and sys.stdout.encoding.lower() != "utf-8":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # type: ignore

ROOT = Path(__file__).parent
ALERT_LOG  = Path("/var/log/multilayer_ids/alerts.jsonl")
REPORT_OUT = ROOT / "data" / "processed" / "eval_report.md"

sys.path.insert(0, str(ROOT))
from src.eval.stats_collector import StatsCollector  # noqa: E402
from src.eval.metrics import evaluate_all_layers     # noqa: E402
from src.inference.engine import IDSEngine           # noqa: E402


# ── System resource sampler ───────────────────────────────────────────────────

def _system_sampler(stats: StatsCollector, stop: threading.Event) -> None:
    try:
        import psutil
    except ImportError:
        print("[!] psutil not installed — skipping CPU/RAM sampling")
        return
    proc = psutil.Process()
    while not stop.wait(5.0):
        try:
            cpu = proc.cpu_percent(interval=1.0)
            ram = proc.memory_info().rss / 1024 / 1024
            stats.record_system(cpu, ram)
        except Exception:
            pass


# ── Report generator ──────────────────────────────────────────────────────────

def _generate_report(live: dict, offline: dict[str, dict]) -> str:
    """Build a markdown evaluation report from live stats + offline metrics."""

    def _lat_row(layer: str, d: dict) -> str:
        if d["n"] == 0:
            return f"| {layer} | — | — | — | — |"
        return (
            f"| {layer} | {d['mean_ms']:.3f} | {d['p50_ms']:.3f} | "
            f"{d['p95_ms']:.3f} | {d['max_ms']:.3f} |"
        )

    def _off_row(layer: str, m: dict) -> str:
        return (
            f"| {layer} | {m['n_test']:,} | {m['accuracy']:.4f} | "
            f"{m['precision']:.4f} | {m['recall']:.4f} | "
            f"{m['f1']:.4f} | {m['auc']:.4f} | "
            f"{m['latency_ms_per_sample']:.4f} | {m['throughput_samples_s']:,.0f} |"
        )

    lats = live.get("latency", {})
    counts = live.get("alert_counts", {})

    lines = [
        "# Phase 6 — Evaluation Report",
        "",
        f"_Generated after {live['elapsed_s']}s of live traffic capture._",
        "",
        "---",
        "",
        "## 1. Offline Model Performance (held-out 30% test split)",
        "",
        "| Layer | N test | Accuracy | Precision | Recall | F1 | AUC | ms/sample | samples/s |",
        "|-------|--------|----------|-----------|--------|-----|-----|-----------|-----------|",
        _off_row("L1 — Decision Tree", offline["L1"]),
        _off_row("L2 — LightGBM",      offline["L2"]),
        _off_row("L3 — LightGBM",      offline["L3"]),
        "",
        "### Confusion matrices (TN / FP / FN / TP)",
        "",
    ]
    for layer, m in offline.items():
        lines.append(
            f"- **{layer}**: TN={m['tn']:,}  FP={m['fp']:,}  FN={m['fn']:,}  TP={m['tp']:,}"
        )

    lines += [
        "",
        "---",
        "",
        "## 2. Live Detection Summary",
        "",
        f"- **Total alerts fired**: {live['alert_total']}",
        f"- **L1 alerts**: {counts.get('L1', 0)}",
        f"- **L2 alerts**: {counts.get('L2', 0)}",
        f"- **L3 alerts**: {counts.get('L3', 0)}",
        "",
        "---",
        "",
        "## 3. End-to-End Alert Latency (inference → alert written)",
        "",
        "_Measures time from inference completion to JSON line written._",
        "",
        "| Layer | Mean (ms) | p50 (ms) | p95 (ms) | Max (ms) |",
        "|-------|-----------|----------|----------|----------|",
        _lat_row("L1", lats.get("L1", {"n": 0})),
        _lat_row("L2", lats.get("L2", {"n": 0})),
        _lat_row("L3", lats.get("L3", {"n": 0})),
        "",
        "---",
        "",
        "## 4. Throughput",
        "",
        f"| Metric | Value |",
        f"|--------|-------|",
        f"| Packets processed | {live['packets_processed']:,} |",
        f"| Flows processed   | {live['flows_processed']:,} |",
        f"| Packet throughput | {live['pkt_throughput_s']:,.1f} pkt/s |",
        f"| Flow throughput   | {live['flow_throughput_s']:,.1f} flows/s |",
        f"| Capture duration  | {live['elapsed_s']}s |",
        "",
        "---",
        "",
        "## 5. Resource Usage (IDS engine process)",
        "",
        f"| Metric | Mean | Peak |",
        f"|--------|------|------|",
        f"| CPU    | {live['cpu_pct_mean']:.1f}% | {live['cpu_pct_max']:.1f}% |",
        f"| RAM    | {live['ram_mb_mean']:.1f} MB | {live['ram_mb_max']:.1f} MB |",
        "",
    ]
    return "\n".join(lines)


# ── Main ──────────────────────────────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(description="Phase 6: IDS evaluation")
    parser.add_argument("--iface",    default="ens33")
    parser.add_argument("--zeek-log", default="/opt/zeek/logs/current/conn.log")
    parser.add_argument("--duration", type=int, default=0,
                        help="Auto-stop after N seconds (0 = Ctrl+C)")
    args = parser.parse_args()

    ALERT_LOG.parent.mkdir(parents=True, exist_ok=True)
    ALERT_LOG.touch(exist_ok=True)

    stats = StatsCollector()

    engine = IDSEngine(
        iface=args.iface,
        zeek_log=Path(args.zeek_log),
        alert_log=ALERT_LOG,
        stats_collector=stats,
    )

    # System sampler runs as a daemon alongside the engine
    sampler_thread = threading.Thread(
        target=_system_sampler,
        args=(stats, engine._stop),
        daemon=True,
        name="T6-SysSampler",
    )
    sampler_thread.start()

    print("=" * 60)
    print(" Phase 6 — Evaluation")
    print(f" Interface : {args.iface}")
    print(f" Alert log : {ALERT_LOG}")
    print(f" Report    : {REPORT_OUT}")
    if args.duration:
        print(f" Duration  : {args.duration}s (auto-stop)")
    else:
        print(" Duration  : until Ctrl+C")
    print("=" * 60)
    print(" Launch attacks from Kali now.")
    print()

    if args.duration > 0:
        timer = threading.Timer(args.duration, engine._stop.set)
        timer.start()

    # engine.run() blocks here until stop signal (Ctrl+C or timer)
    engine.run()

    print("\n[*] Engine stopped. Running offline evaluation...")
    offline = evaluate_all_layers()

    live = stats.summary()

    print("[*] Generating report...")
    report_md = _generate_report(live, offline)
    REPORT_OUT.parent.mkdir(parents=True, exist_ok=True)
    REPORT_OUT.write_text(report_md, encoding="utf-8")

    print(f"[+] Report written to {REPORT_OUT}")
    print()
    print(report_md)


if __name__ == "__main__":
    main()
