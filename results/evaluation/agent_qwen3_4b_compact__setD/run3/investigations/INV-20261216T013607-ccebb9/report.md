# Incident report: case C093900

- Investigation ID: `INV-20261216T013607-ccebb9` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The flow (C093900) shows UDP service with low packet counts (1 each way) and short duration (0.2076s), contradicting flood attack mechanisms requiring high volume. [E01.record, E01.src_pkts, E01.dst_pkts, E01.duration]
2. The detector predicts flood (score 0.5289) but SHAP analysis reveals opposing features (conn_state_SF, hist_resp_d) and benign reference shows UDP flows are common (43.69% of benign). [E02.prediction, E03.shap_conn_state_SF, E03.shap_hist_resp_d, E01.benign_share_proto]

## Security interpretation

1. The observed low packet volume (1 each way) contradicts MITRE ATT&CK T1498.001 (Direct Network Flood) which requires high-volume traffic to overwhelm resources. [E04.ATTACK-T1498.001#p1, E01.src_pkts, E01.dst_pkts]

## Alternative explanations

1. The flow may represent a benign UDP exchange (e.g., STUN protocol) with short duration and low volume, consistent with 71.75% of benign flows having conn_state="SF".

## Uncertainty

The detector score (0.5289) is below 0.6, and the flow's low packet volume (1 each way) contradicts flood attack characteristics. Human review is required to confirm if this is a benign UDP exchange or misclassified traffic. Confidence: 70% (low certainty due to conflicting evidence).

## Limitations

1. The flow has very low packet volume (1 each way), which is atypical for flood attacks (high volume required).
2. SHAP analysis shows opposing features (conn_state_SF) that reduce confidence in flood classification.

## Recommended response

Human review to determine if the flow represents a benign UDP exchange (e.g., STUN) or misclassified traffic.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261216T013607-ccebb9-T01` | observation | {"record_id": "C093900", "proto": "udp", "service": "-", "conn_state": "SF", "history": "Dd", "dst_port": 3478} |
| E01.src_pkts | `INV-20261216T013607-ccebb9-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 1, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 8.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T013607-ccebb9-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261216T013607-ccebb9-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.2076, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 47.7, "position": "within benign 5-95% range"} |
| E02.prediction | `INV-20261216T013607-ccebb9-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.5289, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_conn_state_SF | `INV-20261216T013607-ccebb9-T03` | explanation | {"feature": "conn_state_SF", "value": 1, "contribution": -0.0169, "direction": "opposes", "explained_class": "flood"} |
| E03.shap_hist_resp_d | `INV-20261216T013607-ccebb9-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": -0.024, "direction": "opposes", "explained_class": "flood"} |
| E01.benign_share_proto | `INV-20261216T013607-ccebb9-T01` | benign_comparison | {"field": "proto", "observed": "udp", "share_of_benign_reference_flows": 0.4369} |
| E04.ATTACK-T1498.001#p1 | `INV-20261216T013607-ccebb9-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 4 tool calls, 25957 prompt + 4857 completion tokens, 79.44 s total (0.426 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.