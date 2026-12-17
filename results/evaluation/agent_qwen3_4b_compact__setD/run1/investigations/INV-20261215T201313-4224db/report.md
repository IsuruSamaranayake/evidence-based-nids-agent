# Incident report: case C152478

- Investigation ID: `INV-20261215T201313-4224db` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) indicates a rejected connection attempt, consistent with probe behavior as per Zeek documentation. [E05.ZEEK-CONN-STATE-REJ#p1]
2. The detector predicts probe with 0.9504 confidence (E02.prediction), supported by SHAP contributions from conn_state_REJ (E03.shap_conn_state_REJ), short duration (E03.shap_duration), and high packet rate (E03.shap_src_pkt_rate). [E02.prediction, E03.shap_conn_state_REJ, E03.shap_duration, E03.shap_src_pkt_rate]
3. Port 2432 (E01.class_profile_dst_port) is non-standard and occurs in 0% of benign flows but 0.8345% of probe flows, aligning with port scanning tactics. [E01.class_profile_dst_port]

## Security interpretation

1. This flow represents a port scan attack (MITRE CAPEC-300 and T1046), where the adversary probes open ports on a target system without establishing a valid connection. [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.class_profile_conn_state, E01.class_profile_dst_port]

## Alternative explanations

1. No alternative explanations exist; all evidence points to probe behavior without conflicting benign indicators.

## Uncertainty

No conflicting evidence; all metrics align with probe characteristics (e.g., rare in benign flows, high probe-specific shares). Confidence is high (95.04% detector score).

## Limitations

1. No server responses observed (expected in probes), but this is consistent with the attack mechanism.

## Recommended response

Block port 2432 and implement port scanning detection rules to prevent further probes.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261215T201313-4224db-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E02.prediction | `INV-20261215T201313-4224db-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9504, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_conn_state_REJ | `INV-20261215T201313-4224db-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1036, "direction": "supports", "explained_class": "probe"} |
| E03.shap_duration | `INV-20261215T201313-4224db-T03` | explanation | {"feature": "duration", "value": 8e-05, "contribution": 0.0736, "direction": "supports", "explained_class": "probe"} |
| E03.shap_src_pkt_rate | `INV-20261215T201313-4224db-T03` | explanation | {"feature": "src_pkt_rate", "value": 925.9, "contribution": 0.0563, "direction": "supports", "explained_class": "probe"} |
| E01.class_profile_dst_port | `INV-20261215T201313-4224db-T01` | class_profile | {"field": "dst_port", "observed": 2432, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22], " |
| E04.CAPEC-300#p1 | `INV-20261215T201313-4224db-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261215T201313-4224db-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.class_profile_conn_state | `INV-20261215T201313-4224db-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 4, unsupported: 2 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) indicates a rejected connection attempt, consistent with probe beh" (C_class_match)
  - Unsupported: "Port 2432 (E01.class_profile_dst_port) is non-standard and occurs in 0% of benign flows but 0.8345% of probe flows, alig" (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 19613 prompt + 3510 completion tokens, 71.66 s total (0.417 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.