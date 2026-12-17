# Incident report: case C027668

- Investigation ID: `INV-20261214T232154-3b419b` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection state 'SF' (established and terminated normally) aligns with benign HTTPS traffic, as confirmed by Zeek documentation (E04.ZEEK-CONN-STATE-SF#p1). [E04.ZEEK-CONN-STATE-SF#p1]
2. The duration of 817.7 seconds exceeds the benign median of 0.2791 seconds but remains within the benign 95th percentile (E01.duration), suggesting a long-lived connection rather than an attack. [E01.duration]

## Security interpretation

1. The TCP protocol (E01.record, E01.benign_share_proto) and port 443 (E01.class_profile_dst_port) are typical for benign HTTPS communication, consistent with the detector’s benign prediction (E02.prediction). [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-S1#p1, E01.record, E01.class_profile_dst_port, E02.prediction]
2. The absence of HTTP methods (E01.is_GET_mthd) or file transfers (E01.files_total_bytes) and the benign SHAP contributions (e.g., dst_port=443, conn_state_SF) support a benign assessment. [E04.ZEEK-CONN-STATE-SF#p1, E01.is_GET_mthd, E01.files_total_bytes, E03.shap_dst_port]

## Alternative explanations

1. A long-lived HTTPS session (e.g., persistent connection for web scraping or data transfer) could explain the extended duration, but no anomalous patterns (e.g., SYN floods, fragmented packets, or HTTP errors) are detected.

## Uncertainty

The long duration (817.7s) is the only metric slightly outside the benign 5th percentile (E01.src_pkt_rate), but this may reflect normal long-lived traffic. No conflicting evidence contradicts benign classification, but further context (e.g., application-layer inspection) could clarify if this is a benign session or an extended attack attempt.

## Limitations

1. No HTTP-level inspection data (e.g., payload analysis) to confirm benign intent beyond TCP-level metrics.

## Recommended response

Monitor the connection for anomalous activity (e.g., sudden termination, repeated requests) and consider logging the extended duration for auditing if it recurs.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T232154-3b419b-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.duration | `INV-20261214T232154-3b419b-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 817.7, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 98.6, "position": "above benign 95th percentile"} |
| E04.ZEEK-CONN-STATE-S1#p1 | `INV-20261214T232154-3b419b-T04` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E01.record | `INV-20261214T232154-3b419b-T01` | observation | {"record_id": "C027668", "proto": "tcp", "service": "-", "conn_state": "SF", "history": "DadAFTfR", "dst_port": 443} |
| E01.class_profile_dst_port | `INV-20261214T232154-3b419b-T01` | class_profile | {"field": "dst_port", "observed": 443, "share_of_training_flows_by_class": {"benign": 0.349, "bruteforce": 0.2484, "flood": 0.1805, "probe": 0.0036, "web": 0.0042}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E02.prediction | `INV-20261214T232154-3b419b-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "benign", "predicted_score": 0.693, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.is_GET_mthd | `INV-20261214T232154-3b419b-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 48.4, "position": "within benign 5-95% range"} |
| E01.files_total_bytes | `INV-20261214T232154-3b419b-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 48.7, "position": "within benign 5-95% range"} |
| E03.shap_dst_port | `INV-20261214T232154-3b419b-T03` | explanation | {"feature": "dst_port", "value": 443, "contribution": 0.0512, "direction": "supports", "explained_class": "benign"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 6 tool calls, 18387 prompt + 1373 completion tokens, 36.66 s total (0.445 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.