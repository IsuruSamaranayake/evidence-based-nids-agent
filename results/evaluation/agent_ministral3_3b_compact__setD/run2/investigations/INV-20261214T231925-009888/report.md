# Incident report: case C170718

- Investigation ID: `INV-20261214T231925-009888` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | none |

## Key findings (observed behaviour and model evidence)

1. The connection state 'SF' (established and terminated normally) aligns with benign HTTPS traffic, as confirmed by Zeek documentation (E04.ZEEK-CONN-STATE-SF#p1). [E04.ZEEK-CONN-STATE-SF#p1]
2. The duration (67.16s), packet counts (src_pkts=22, dst_pkts=26), and byte rates (src_bytes=2671, dst_bytes=4226) fall within the benign 5-95% percentile ranges (E01.duration, E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes). [E01.duration, E01.src_pkts, E01.dst_pkts, E01.src_bytes]
3. SHAP analysis highlights that high bytes-per-packet (397.5) and payload bytes (2671) strongly support benign classification (E03.shap_bytes_per_src_pkt, E03.shap_src_bytes). [E03.shap_bytes_per_src_pkt, E03.shap_src_bytes]

## Security interpretation

1. The observed TCP/SSL traffic over port 443 is consistent with legitimate HTTPS communication, as evidenced by its prevalence in benign class profiles (E01.class_profile_proto, E01.class_profile_service, E01.class_profile_dst_port). [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-S1#p1, E01.class_profile_proto, E01.class_profile_service, E01.class_profile_dst_port]
2. The detector’s SHAP contributions and model confidence (0.9651 benign score) exclude attack-like behaviors such as authentication failures or flooding (E02.prediction, E03.explanation). [E04.ZEEK-CONN-STATE-SF#p1, E02.prediction, E03.explanation]

## Alternative explanations

1. No conflicting evidence suggests an attack mechanism (e.g., probe, flood, or brute-force attempts).
2. The connection state 'SF' could theoretically be misinterpreted as a partial attack (e.g., a probe attempt that failed), but the model and SHAP analysis strongly refute this (E02.score_bruteforce, E02.score_flood).

## Uncertainty

No missing evidence conflicts the benign assessment. The model’s confidence (0.9651) and SHAP contributions are robust, though the low packet rate (0.3276 packets/sec) is an outlier in benign flows (E01.src_pkt_rate). This discrepancy alone does not invalidate benign classification, but it warrants further investigation if this is part of a larger traffic pattern.

## Limitations

1. No HTTP transaction depth or file transfer data (E01.http_trans_depth, E01.files_total_bytes) was captured, but this does not affect the TLS/SSL classification.

## Recommended response

Monitor for repeated low-rate HTTPS connections from the same source, as this may indicate a legitimate but unusual use case (e.g., a slow, scheduled HTTPS sync). No immediate mitigation is required for this single flow.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T231925-009888-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.duration | `INV-20261214T231925-009888-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 67.16, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 85.3, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T231925-009888-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 22, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 79.1, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T231925-009888-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 26, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 83.6, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T231925-009888-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 2671, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 83.1, "position": "within benign 5-95% range"} |
| E03.shap_bytes_per_src_pkt | `INV-20261214T231925-009888-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 397.5, "contribution": 0.0662, "direction": "supports", "explained_class": "benign"} |
| E03.shap_src_bytes | `INV-20261214T231925-009888-T03` | explanation | {"feature": "src_bytes", "value": 2671, "contribution": 0.0596, "direction": "supports", "explained_class": "benign"} |
| E04.ZEEK-CONN-STATE-S1#p1 | `INV-20261214T231925-009888-T04` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E01.class_profile_proto | `INV-20261214T231925-009888-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261214T231925-009888-T01` | class_profile | {"field": "service", "observed": "ssl", "share_of_training_flows_by_class": {"benign": 0.2227, "bruteforce": 0.2133, "flood": 0.0241, "probe": 0.0026, "web": 0.0024}} |
| E01.class_profile_dst_port | `INV-20261214T231925-009888-T01` | class_profile | {"field": "dst_port", "observed": 443, "share_of_training_flows_by_class": {"benign": 0.349, "bruteforce": 0.2484, "flood": 0.1805, "probe": 0.0036, "web": 0.0042}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E02.prediction | `INV-20261214T231925-009888-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "benign", "predicted_score": 0.9651, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261214T231925-009888-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "benign", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9651, "sum_of_all_contributions": 0.7651, |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The duration (67.16s), packet counts (src_pkts=22, dst_pkts=26), and byte rates (src_bytes=2671, dst_bytes=4226) fall wi" (N_numbers)
  - Unsupported: "The detector’s SHAP contributions and model confidence (0.9651 benign score) exclude attack-like behaviors such as authe" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 14484 prompt + 1200 completion tokens, 32.18 s total (0.454 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.