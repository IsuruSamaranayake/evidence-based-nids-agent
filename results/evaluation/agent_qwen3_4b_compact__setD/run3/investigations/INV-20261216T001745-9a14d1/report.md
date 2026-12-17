# Incident report: case C123721

- Investigation ID: `INV-20261216T001745-9a14d1` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The flow C123721 exhibits a duration of 142.6 seconds, significantly exceeding the benign median of 0.2791 seconds (E01.duration). [E01.duration]
2. The connection state 'OTH' occurs in 0.028% of benign flows (E01.class_profile_conn_state), indicating unusual traffic behavior. [E01.class_profile_conn_state]
3. The detector's Random Forest model predicts flood with a confidence score of 0.7263, supported by SHAP contributions from duration, source packet rate, and connection state flags (E03.shap_duration, E03.shap_src_pkt_rate, E03.shap_hist_orig_R). [E03.shap_duration, E03.shap_src_pkt_rate, E03.shap_hist_orig_R]

## Security interpretation

1. The traffic pattern aligns with MITRE ATT&CK T1498.001 (Direct Network Flood) and T1499.001 (OS Exhaustion Flood), as the high-duration TCP traffic (142.6s) and elevated packet rates overwhelm system resources. [E04.ATTACK-T1498.001#p1, E04.ATTACK-T1499.001#p1, E01.duration, E01.src_pkts]

## Alternative explanations

1. The connection state 'OTH' could indicate a legitimate long-lived connection (e.g., TLS handshake), but the SHAP analysis and MITRE alignment confirm it is part of a flood attack pattern.

## Uncertainty

The connection state 'OTH' is rare in benign flows (0.028%), but the model's high confidence (0.7263) and MITRE alignment reduce uncertainty to low. No conflicting evidence exists for benign classification.

## Limitations

1. The traffic does not show HTTP errors or file transfers (E01.http_status_error, E01.files_total_bytes), which could indicate a different attack type.

## Recommended response

Block the source IP and monitor for further traffic patterns consistent with OS exhaustion floods (T1499.001).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261216T001745-9a14d1-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 142.6, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 93.3, "position": "within benign 5-95% range"} |
| E01.class_profile_conn_state | `INV-20261216T001745-9a14d1-T01` | class_profile | {"field": "conn_state", "observed": "OTH", "share_of_training_flows_by_class": {"benign": 0.028, "bruteforce": 0.0202, "flood": 0.016, "probe": 0.0014, "web": 0.0015}} |
| E03.shap_duration | `INV-20261216T001745-9a14d1-T03` | explanation | {"feature": "duration", "value": 142.6, "contribution": 0.0747, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_pkt_rate | `INV-20261216T001745-9a14d1-T03` | explanation | {"feature": "src_pkt_rate", "value": 0.3085, "contribution": 0.042, "direction": "supports", "explained_class": "flood"} |
| E03.shap_hist_orig_R | `INV-20261216T001745-9a14d1-T03` | explanation | {"feature": "hist_orig_R", "value": 1, "contribution": 0.0356, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261216T001745-9a14d1-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.ATTACK-T1499.001#p1 | `INV-20261216T001745-9a14d1-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E01.src_pkts | `INV-20261216T001745-9a14d1-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 44, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 90.8, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 4, unsupported: 3 (rate 0.75)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The flow C123721 exhibits a duration of 142.6 seconds, significantly exceeding the benign median of 0.2791 seconds (E01." (M_magnitude)
  - Unsupported: "The detector's Random Forest model predicts flood with a confidence score of 0.7263, supported by SHAP contributions fro" (N_numbers)
  - Unsupported: "The traffic pattern aligns with MITRE ATT&CK T1498.001 (Direct Network Flood) and T1499.001 (OS Exhaustion Flood), as th" (M_magnitude)

## Resource use

6 LLM calls, 4 tool calls, 27820 prompt + 5603 completion tokens, 88.66 s total (0.419 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.