# Phase 6 — Evaluation Report

_Generated after 310.9s of live traffic capture._

---

## 1. Offline Model Performance (held-out 30% test split)

| Layer | N test | Accuracy | Precision | Recall | F1 | AUC | ms/sample | samples/s |
|-------|--------|----------|-----------|--------|-----|-----|-----------|-----------|
| L1 — Decision Tree | 19,660 | 0.9983 | 0.9975 | 0.9984 | 0.9980 | 0.9992 | 0.0001 | 11,127,632 |
| L2 — LightGBM | 407,160 | 0.9822 | 0.9861 | 0.9848 | 0.9854 | 0.9989 | 0.0038 | 260,920 |
| L3 — LightGBM | 255,915 | 0.9535 | 0.9940 | 0.9526 | 0.9729 | 0.9942 | 0.0020 | 511,054 |

### Confusion matrices (TN / FP / FN / TP)

- **L1**: TN=11,271  FP=21  FN=13  TP=8,355
- **L2**: TN=154,277  FP=3,467  FN=3,799  TP=245,617
- **L3**: TN=30,746  FP=1,295  FN=10,605  TP=213,269

---

## 2. Live Detection Summary

- **Total alerts fired**: 35
- **L1 alerts**: 2
- **L2 alerts**: 32
- **L3 alerts**: 1

---

## 3. End-to-End Alert Latency (inference → alert written)

_Measures time from inference completion to JSON line written._

| Layer | Mean (ms) | p50 (ms) | p95 (ms) | Max (ms) |
|-------|-----------|----------|----------|----------|
| L1 | 4.399 | 6.473 | 6.473 | 6.473 |
| L2 | 4.819 | 1.131 | 20.210 | 42.825 |
| L3 | 0.222 | 0.222 | 0.222 | 0.222 |

---

## 4. Throughput

| Metric | Value |
|--------|-------|
| Packets processed | 3,860 |
| Flows processed   | 550 |
| Packet throughput | 12.4 pkt/s |
| Flow throughput   | 1.8 flows/s |
| Capture duration  | 310.9s |

---

## 5. Resource Usage (IDS engine process)

| Metric | Mean | Peak |
|--------|------|------|
| CPU    | 45.4% | 102.9% |
| RAM    | 97.7 MB | 235.9 MB |
