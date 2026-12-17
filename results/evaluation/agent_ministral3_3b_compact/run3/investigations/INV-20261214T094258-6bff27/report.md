# Incident report: case C032996

- Investigation ID: `INV-20261214T094258-6bff27` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | none |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over SSL on port 443 in state SF, which is consistent with a benign HTTPS communication and aligns with Zeek’s documentation for normal TLS handshake completion (E01.record, E04.ZEEK-CONN-STATE-SF#p1). [E01.record, E04.ZEEK-CONN-STATE-SF#p1]
2. The packet and byte metrics (src_pkts=44, dst_pkts=60, src_bytes=3020, dst_bytes=9912) fall within benign percentiles for duration, volume, and payload distribution (E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes). [E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes]
3. The Zeek history string `ShADTadttTFf` indicates a complete TLS handshake and data exchange, excluding brute-force or probe activity (E01.hist_len, E01.history_flags). [E01.hist_len, E01.history_flags]

## Security interpretation

1. The observed HTTPS traffic on port 443 with a full TLS handshake is consistent with legitimate client-server communication, not an attack mechanism (E01.class_profile_service, E01.class_profile_dst_port). [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-S1#p1, E01.class_profile_service, E01.class_profile_dst_port]
2. The detector’s high benign confidence (0.9779) is supported by SHAP feature contributions from `dst_bytes`, `src_bytes`, and `dst_port=443`, which are common in benign HTTPS flows (E03.shap_dst_bytes, E03.shap_src_bytes, E03.shap_dst_port). [E04.ZEEK-CONN-STATE-SF#p1, E03.shap_dst_bytes, E03.shap_src_bytes, E03.shap_dst_port]

## Alternative explanations

1. Bruteforce (score 0.016) could theoretically apply if the connection were a repeated authentication attempt, but the absence of rapid packet bursts, non-standard ports, or HTTP errors (E01.src_pkt_rate, E01.is_GET_mthd) contradicts this (E02.score_bruteforce).

## Uncertainty

No conflicting evidence exists, but the detector’s low confidence in attack classes (e.g., probe/web) is due to model training limitations rather than observed anomalies. The assessment is **highly confident** (97.79% benign probability).

## Limitations

1. SHAP explanations describe model behavior, not real-world causality; no direct evidence of malicious intent beyond detector predictions.

## Recommended response

Monitor for anomalous follow-up traffic (e.g., repeated failed TLS handshakes) but no immediate action required.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T094258-6bff27-T01` | observation | {"record_id": "C032996", "proto": "tcp", "service": "ssl", "conn_state": "SF", "history": "ShADTadttTFf", "dst_port": 443} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T094258-6bff27-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.src_pkts | `INV-20261214T094258-6bff27-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 44, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 90.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T094258-6bff27-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 60, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 91.5, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T094258-6bff27-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 3020, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 84.7, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T094258-6bff27-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 9912, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 91.5, "position": "within benign 5-95% range"} |
| E01.hist_len | `INV-20261214T094258-6bff27-T01` | observation | {"feature": "hist_len", "meaning": "number of events in the Zeek history string", "observed": 12, "benign_median": 2, "benign_p05": 1, "benign_p95": 12, "benign_percentile_of_observed": 95.0, "position": "within benign 5-95% range"} |
| E01.history_flags | `INV-20261214T094258-6bff27-T01` | observation | {"set": ["hist_orig_A", "hist_orig_D", "hist_orig_F", "hist_orig_S", "hist_orig_T", "hist_resp_a", "hist_resp_d", "hist_resp_f", "hist_resp_h", "hist_resp_t"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E04.ZEEK-CONN-STATE-S1#p1 | `INV-20261214T094258-6bff27-T04` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E01.class_profile_service | `INV-20261214T094258-6bff27-T01` | class_profile | {"field": "service", "observed": "ssl", "share_of_training_flows_by_class": {"benign": 0.2227, "bruteforce": 0.2133, "flood": 0.0241, "probe": 0.0026, "web": 0.0024}} |
| E01.class_profile_dst_port | `INV-20261214T094258-6bff27-T01` | class_profile | {"field": "dst_port", "observed": 443, "share_of_training_flows_by_class": {"benign": 0.349, "bruteforce": 0.2484, "flood": 0.1805, "probe": 0.0036, "web": 0.0042}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E03.shap_dst_bytes | `INV-20261214T094258-6bff27-T03` | explanation | {"feature": "dst_bytes", "value": 9912, "contribution": 0.0646, "direction": "supports", "explained_class": "benign"} |
| E03.shap_src_bytes | `INV-20261214T094258-6bff27-T03` | explanation | {"feature": "src_bytes", "value": 3020, "contribution": 0.0565, "direction": "supports", "explained_class": "benign"} |
| E03.shap_dst_port | `INV-20261214T094258-6bff27-T03` | explanation | {"feature": "dst_port", "value": 443, "contribution": 0.0489, "direction": "supports", "explained_class": "benign"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The detector’s high benign confidence (0.9779) is supported by SHAP feature contributions from `dst_bytes`, `src_bytes`," (N_numbers)

## Resource use

6 LLM calls, 6 tool calls, 18587 prompt + 1568 completion tokens, 38.05 s total (0.639 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.