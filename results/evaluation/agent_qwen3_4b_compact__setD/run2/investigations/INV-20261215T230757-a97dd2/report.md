# Incident report: case C023671

- Investigation ID: `INV-20261215T230757-a97dd2` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **incomplete** (required evidence unavailable: ['explain_prediction'])

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | medium |

## Key findings (observed behaviour and model evidence)

1. The detector predicts flood with 99.88% confidence (E02.score_flood=0.9988) but the required evidence explain_prediction is unavailable [E02.score_flood]
2. UDP traffic with service '-' and connection state S0 (E01.proto, E01.service, E01.conn_state) aligns with flood class profiles where service '-' occurs in 84.48% of flood flows (E01.class_profile_service) and connection state S0 occurs in 40.19% of flood flows (E01.class_profile_conn_state) [E01.class_profile_service, E01.class_profile_conn_state]

## Security interpretation

1. The observed one-way traffic (55 packets sent, 0 replies) matches MITRE ATT&CK T1498.001 (Direct Network Flood) which uses UDP to overwhelm targets without responses (E03.ATTACK-T1498.001#p1) [E03.ATTACK-T1498.001#p1, E01.src_pkts, E01.dst_pkts]

## Alternative explanations

1. No alternative explanations found

## Uncertainty

Required evidence explain_prediction is unavailable (per EVIDENCE INDEX), so the decision must be insufficient_evidence

## Limitations

1. No evidence of HTTP traffic (http_trans_depth=0) or file transfers (files_total_bytes=0) to rule out other benign use cases

## Recommended response

Re-run analysis with explain_prediction to determine attack class

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_flood | `INV-20261215T230757-a97dd2-T02` | prediction | {"class": "flood", "score": 0.9988} |
| E01.class_profile_service | `INV-20261215T230757-a97dd2-T01` | class_profile | {"field": "service", "observed": "-", "share_of_training_flows_by_class": {"benign": 0.3083, "bruteforce": 0.2232, "flood": 0.8448, "probe": 0.9862, "web": 0.0089}} |
| E01.class_profile_conn_state | `INV-20261215T230757-a97dd2-T01` | class_profile | {"field": "conn_state", "observed": "S0", "share_of_training_flows_by_class": {"benign": 0.0862, "bruteforce": 0.0471, "flood": 0.4019, "probe": 0.1308, "web": 0.0023}} |
| E03.ATTACK-T1498.001#p1 | `INV-20261215T230757-a97dd2-T03` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E01.src_pkts | `INV-20261215T230757-a97dd2-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 55, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 92.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261215T230757-a97dd2-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': False, 'retrieve_security_knowledge': True}
- Evidence references resolved: 6/6
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **NOT VALID**

## Resource use

8 LLM calls, 3 tool calls, 35934 prompt + 5638 completion tokens, 123.35 s total (0.02 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.