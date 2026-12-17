# Incident report: case C170718

- Investigation ID: `INV-20261214T222019-516a3d` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | none |

## Key findings (observed behaviour and model evidence)

1. The connection state 'SF' indicates a normal TCP connection establishment and termination, as confirmed by Zeek documentation (E04.ZEEK-CONN-STATE-SF#p1). [E04.ZEEK-CONN-STATE-SF#p1]
2. The connection duration (67.16 seconds) and packet/byte metrics (src_bytes=2671, dst_bytes=4226) fall within the benign 5-95% percentile ranges (E01.duration, E01.src_bytes, E01.dst_bytes). [E01.duration, E01.src_bytes, E01.dst_bytes]
3. The presence of SSL traffic (service= [E01.benign_share_service]
4. The Zeek history flags (e.g., `hist_orig_A`, `hist_resp_d`) reflect a complete TCP handshake and data exchange, typical of benign SSL communication (E01.history_flags). [E01.history_flags]

## Security interpretation

1. The observed traffic patterns align with normal HTTPS communication, where SSL encryption is used for secure data transfer, supported by the benign class profile for `proto= [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-S1#p1, E01.class_profile_proto, E01.class_profile_service]
2. The high SHAP contributions for `src_bytes` and `dst_bytes` (e.g., 2671 and 4226) strongly support benign classification, despite `dst_port=443` being less common in attack classes like web traffic (E03.shap_src_bytes, E03.shap_dst_bytes, E01.class_profile_dst_port). [E04.ZEEK-CONN-STATE-SF#p1, E01.class_profile_dst_port, E03.shap_src_bytes, E03.shap_dst_bytes]

## Alternative explanations

1. None detected. The evidence is consistent with benign HTTPS traffic.

## Uncertainty

None. The detector’s high confidence (0.9651 benign score) and all metrics falling within benign percentiles provide strong evidence against attack-like behavior. No conflicting evidence was found.

## Limitations

1. The model’s SHAP attribution describes model behavior, not real-world causality, so while the traffic appears benign, external validation (e.g., application-layer inspection) could further confirm this.

## Recommended response

No further action required. The connection is classified as benign and does not require investigation.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T222019-516a3d-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.duration | `INV-20261214T222019-516a3d-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 67.16, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 85.3, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T222019-516a3d-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 2671, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 83.1, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T222019-516a3d-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 4226, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 81.2, "position": "within benign 5-95% range"} |
| E01.benign_share_service | `INV-20261214T222019-516a3d-T01` | benign_comparison | {"field": "service", "observed": "ssl", "share_of_benign_reference_flows": 0.2227} |
| E01.history_flags | `INV-20261214T222019-516a3d-T01` | observation | {"set": ["hist_orig_A", "hist_orig_D", "hist_orig_F", "hist_orig_S", "hist_orig_T", "hist_resp_a", "hist_resp_d", "hist_resp_f", "hist_resp_h", "hist_resp_r", "hist_resp_t"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E04.ZEEK-CONN-STATE-S1#p1 | `INV-20261214T222019-516a3d-T04` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E01.class_profile_proto | `INV-20261214T222019-516a3d-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261214T222019-516a3d-T01` | class_profile | {"field": "service", "observed": "ssl", "share_of_training_flows_by_class": {"benign": 0.2227, "bruteforce": 0.2133, "flood": 0.0241, "probe": 0.0026, "web": 0.0024}} |
| E01.class_profile_dst_port | `INV-20261214T222019-516a3d-T01` | class_profile | {"field": "dst_port", "observed": 443, "share_of_training_flows_by_class": {"benign": 0.349, "bruteforce": 0.2484, "flood": 0.1805, "probe": 0.0036, "web": 0.0042}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E03.shap_src_bytes | `INV-20261214T222019-516a3d-T03` | explanation | {"feature": "src_bytes", "value": 2671, "contribution": 0.0596, "direction": "supports", "explained_class": "benign"} |
| E03.shap_dst_bytes | `INV-20261214T222019-516a3d-T03` | explanation | {"feature": "dst_bytes", "value": 4226, "contribution": 0.0461, "direction": "supports", "explained_class": "benign"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 6, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 14572 prompt + 1138 completion tokens, 31.74 s total (0.47 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.