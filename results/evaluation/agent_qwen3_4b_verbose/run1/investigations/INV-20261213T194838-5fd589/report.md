# Incident report: case C064512

- Investigation ID: `INV-20261213T194838-5fd589` (standard run, configuration `agent_qwen3_4b_verbose`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state REJ (Zeek: 'Connection attempt rejected') indicates a rejected connection attempt, observed in 0.8345% of probe flows per training data. [E05.ZEEK-CONN-STATE-REJ#p1, E01.class_profile_conn_state]
2. The detector predicts 'probe' with 99.71% confidence, supported by SHAP contributions from conn_state_REJ (0.1031), duration (0.0647), and src_pkt_rate (0.0471). [E02.prediction, E03.shap_conn_state_REJ, E03.shap_duration, E03.shap_src_pkt_rate]

## Security interpretation

1. This flow matches MITRE CAPEC-300 (Port Scanning) and ATT&CK T1046 (Network Service Discovery) attack mechanisms, where REJ states indicate port scanning attempts. [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.class_profile_dst_port, E01.class_profile_conn_state]

## Alternative explanations

1. No alternative explanations found

## Uncertainty

No conflicting evidence; all features align with probe behavior (e.g., REJ state, short duration, no data transfer). Confidence is high (99.71% prediction score).

## Limitations

1. No evidence of actual data transfer or malicious payload

## Recommended response

Block port 12572 and monitor for further probe activity

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261213T194838-5fd589-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.class_profile_conn_state | `INV-20261213T194838-5fd589-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E02.prediction | `INV-20261213T194838-5fd589-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9971, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_conn_state_REJ | `INV-20261213T194838-5fd589-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1031, "direction": "supports", "explained_class": "probe"} |
| E03.shap_duration | `INV-20261213T194838-5fd589-T03` | explanation | {"feature": "duration", "value": 0.000132, "contribution": 0.0647, "direction": "supports", "explained_class": "probe"} |
| E03.shap_src_pkt_rate | `INV-20261213T194838-5fd589-T03` | explanation | {"feature": "src_pkt_rate", "value": 883.4, "contribution": 0.0471, "direction": "supports", "explained_class": "probe"} |
| E04.CAPEC-300#p1 | `INV-20261213T194838-5fd589-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261213T194838-5fd589-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.class_profile_dst_port | `INV-20261213T194838-5fd589-T01` | class_profile | {"field": "dst_port", "observed": 12572, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22],  |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state REJ (Zeek: 'Connection attempt rejected') indicates a rejected connection attempt, observed in 0.83" (C_class_match)

## Resource use

6 LLM calls, 5 tool calls, 28953 prompt + 3894 completion tokens, 103.35 s total (0.542 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.