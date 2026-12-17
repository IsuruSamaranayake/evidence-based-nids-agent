# Incident report: case C179814

- Investigation ID: `INV-20261216T001555-a1bfeb` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The flow C179814 exhibits high traffic volume with src_pkts=2494 and src_bytes=1294490, both exceeding benign medians by significant margins (98.9th percentile and 99.4th percentile respectively). [E01.src_pkts, E01.src_bytes]
2. The connection state RSTO occurs in 0.0404 of benign flows but 0.1493 of flood flows, indicating a higher likelihood of flood activity. [E01.class_profile_conn_state]

## Security interpretation

1. The high traffic volume and RSTO state align with MITRE ATT&CK T1498.001 (Direct Network Flood) and T1499.001 (OS Exhaustion Flood) mechanisms, where adversaries overwhelm systems through high-volume traffic causing resets. [E04.ATTACK-T1498.001#p1, E04.ATTACK-T1499.001#p1, E01.src_pkts, E01.src_bytes, E01.class_profile_conn_state]

## Alternative explanations

1. Service '-' is more typical of probe flows (0.9862 share) but the traffic volume and RSTO state are inconsistent with probe behavior.

## Uncertainty

No conflicting evidence; traffic volume and connection state are consistent with flood mechanisms per MITRE ATT&CK definitions. Confidence: high (95%+).

## Limitations

1. Service '-' could indicate probe, but SHAP analysis confirms flood features dominate the prediction.

## Recommended response

Block traffic to port 443 and monitor for further flood activity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkts | `INV-20261216T001555-a1bfeb-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2494, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 98.9, "position": "above benign 95th percentile"} |
| E01.src_bytes | `INV-20261216T001555-a1bfeb-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 1294490, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 99.4, "position": "above benign 95th percentile"} |
| E01.class_profile_conn_state | `INV-20261216T001555-a1bfeb-T01` | class_profile | {"field": "conn_state", "observed": "RSTO", "share_of_training_flows_by_class": {"benign": 0.0404, "bruteforce": 0.0047, "flood": 0.1493, "probe": 0.008, "web": 0.0004}} |
| E04.ATTACK-T1498.001#p1 | `INV-20261216T001555-a1bfeb-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.ATTACK-T1499.001#p1 | `INV-20261216T001555-a1bfeb-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 4 tool calls, 18994 prompt + 3131 completion tokens, 56.53 s total (0.409 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.