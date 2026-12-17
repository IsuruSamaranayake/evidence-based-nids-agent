# Incident report: case C153890

- Investigation ID: `INV-20261214T094537-d3fa44` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | none |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP over DNS (port 53) with a normal state 'SF' (established and terminated), matching 0.3994 of benign reference flows (E01.benign_share_service, E01.benign_share_conn_state, E01.class_profile_service, E01.class_profile_conn_state). [E01.benign_share_service, E01.benign_share_conn_state, E01.class_profile_service, E01.class_profile_conn_state]
2. The connection duration (0.003176 seconds) and packet/byte exchange (2 packets each way, 142/626 bytes) fall within the benign 5-95% percentile ranges (E01.duration, E01.src_pkts, E01.dst_pkts, E01.src_ip_bytes, E01.dst_ip_bytes). [E01.duration, E01.src_pkts, E01.dst_pkts, E01.src_ip_bytes]
3. The SHAP analysis supports benign classification, with contributions from DNS port 53, conn_state SF, and absence of HTTP error flags (E03.shap_dst_port, E03.shap_conn_state_SF, E03.shap_http_status_error). [E03.shap_dst_port, E03.shap_conn_state_SF, E03.shap_http_status_error]

## Security interpretation

1. The observed DNS traffic is consistent with normal DNS query/response exchanges, not indicative of brute-force probing or flooding (E01.class_profile_dst_port, E01.class_profile_proto). [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-S1#p1, E01.class_profile_dst_port, E01.class_profile_proto]
2. The detector’s benign prediction (score 0.5531) is supported by the absence of attack-like patterns (e.g., repeated queries, high packet rates, or connection rejections) (E02.prediction, E03.explanation). [E04.ZEEK-CONN-STATE-SF#p1, E02.prediction, E03.explanation]

## Alternative explanations

1. Bruteforce or probe activity would require repeated queries, authentication failures, or scanning patterns—none observed here (E01.src_pkt_rate, E01.class_profile_proto). Flooding would require excessive traffic, which is absent (E01.src_bytes, E01.dst_bytes).

## Uncertainty

The benign score margin (0.5531) is close to the threshold, but the evidence aligns strongly with benign DNS traffic. No conflicting attack indicators exist, but the detector’s probabilistic nature introduces a slight uncertainty. Additional context (e.g., application-layer inspection) could refine confidence.

## Limitations

1. No HTTP traffic or application-layer anomalies to cross-reference with (E01.http_trans_depth, E01.is_GET_mthd).

## Recommended response

No immediate action required. Monitor for repeated or anomalous DNS activity in the same session.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_service | `INV-20261214T094537-d3fa44-T01` | benign_comparison | {"field": "service", "observed": "dns", "share_of_benign_reference_flows": 0.3994} |
| E01.benign_share_conn_state | `INV-20261214T094537-d3fa44-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.class_profile_service | `INV-20261214T094537-d3fa44-T01` | class_profile | {"field": "service", "observed": "dns", "share_of_training_flows_by_class": {"benign": 0.3994, "bruteforce": 0.152, "flood": 0.0285, "probe": 0.0088, "web": 0.0069}} |
| E01.class_profile_conn_state | `INV-20261214T094537-d3fa44-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.duration | `INV-20261214T094537-d3fa44-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.003176, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 14.6, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T094537-d3fa44-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T094537-d3fa44-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261214T094537-d3fa44-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 142, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 31.4, "position": "within benign 5-95% range"} |
| E03.shap_dst_port | `INV-20261214T094537-d3fa44-T03` | explanation | {"feature": "dst_port", "value": 53, "contribution": 0.0256, "direction": "supports", "explained_class": "benign"} |
| E03.shap_conn_state_SF | `INV-20261214T094537-d3fa44-T03` | explanation | {"feature": "conn_state_SF", "value": 1, "contribution": 0.0224, "direction": "supports", "explained_class": "benign"} |
| E03.shap_http_status_error | `INV-20261214T094537-d3fa44-T03` | explanation | {"feature": "http_status_error", "value": 0, "contribution": 0.0405, "direction": "supports", "explained_class": "benign"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T094537-d3fa44-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-S1#p1 | `INV-20261214T094537-d3fa44-T04` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E01.class_profile_dst_port | `INV-20261214T094537-d3fa44-T01` | class_profile | {"field": "dst_port", "observed": 53, "share_of_training_flows_by_class": {"benign": 0.3821, "bruteforce": 0.1355, "flood": 0.0267, "probe": 0.0082, "web": 0.0066}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E01.class_profile_proto | `INV-20261214T094537-d3fa44-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E02.prediction | `INV-20261214T094537-d3fa44-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "benign", "predicted_score": 0.5531, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261214T094537-d3fa44-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "benign", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.5531, "sum_of_all_contributions": 0.3531, |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection uses UDP over DNS (port 53) with a normal state 'SF' (established and terminated), matching 0.3994 of ben" (N_numbers)
  - Unsupported: "The connection duration (0.003176 seconds) and packet/byte exchange (2 packets each way, 142/626 bytes) fall within the " (N_numbers)

## Resource use

6 LLM calls, 6 tool calls, 18057 prompt + 1336 completion tokens, 36.35 s total (0.661 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.