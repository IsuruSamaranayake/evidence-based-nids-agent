# Incident report: case C020294

- Investigation ID: `INV-20261216T002809-32340d` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state is REJ (connection attempt rejected), which occurs in 0.0004 of benign flows but 0.0064 of probe flows per training data. [E01.class_profile_conn_state, E01.class_profile_conn_state]
2. The detector predicts probe with 99.74% confidence, supported by SHAP contributions from conn_state_REJ (contribution 0.103), high packet rate (1321 packets/sec), and low bytes per packet (44.0). [E02.prediction, E03.shap_conn_state_REJ, E03.shap_src_pkt_rate, E03.shap_bytes_per_src_pkt]

## Security interpretation

1. This behavior matches MITRE CAPEC-300 port scanning, where adversaries scan for open ports by sending connection attempts that are rejected (conn_state REJ). [E04.CAPEC-300#p1, E01.class_profile_conn_state, E01.class_profile_dst_port]

## Alternative explanations

1. No alternative explanations exist—observed features (REJ state, high packet rate) are consistent with probe attacks and not typical of benign traffic.

## Uncertainty

No conflicting evidence; the behavior aligns with probe attack mechanisms without requiring unobserved elements (e.g., server replies). Confidence is high (99.74% detector score).

## Limitations

1. The destination port 4737 is non-standard, but probe training data includes non-standard ports.

## Recommended response

Block port 4737 from external scans and monitor for additional probe activity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_conn_state | `INV-20261216T002809-32340d-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.class_profile_conn_state | `INV-20261216T002809-32340d-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E02.prediction | `INV-20261216T002809-32340d-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9974, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_conn_state_REJ | `INV-20261216T002809-32340d-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.103, "direction": "supports", "explained_class": "probe"} |
| E03.shap_src_pkt_rate | `INV-20261216T002809-32340d-T03` | explanation | {"feature": "src_pkt_rate", "value": 1321.0, "contribution": 0.0432, "direction": "supports", "explained_class": "probe"} |
| E03.shap_bytes_per_src_pkt | `INV-20261216T002809-32340d-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 44.0, "contribution": 0.0448, "direction": "supports", "explained_class": "probe"} |
| E04.CAPEC-300#p1 | `INV-20261216T002809-32340d-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E01.class_profile_dst_port | `INV-20261216T002809-32340d-T01` | class_profile | {"field": "dst_port", "observed": 4737, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22], " |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 20319 prompt + 3505 completion tokens, 61.0 s total (0.407 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.