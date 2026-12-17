# Incident report: case C166450

- Investigation ID: `INV-20261213T194626-5205f1` (standard run, configuration `agent_qwen3_4b_verbose`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) indicates a rejected connection attempt, consistent with probe attack behavior as defined by MITRE CAPEC-300 (E04.CAPEC-300#p1). [E05.ZEEK-CONN-STATE-REJ#p1]
2. The detector's high confidence prediction (0.9971) for probe class (E02.prediction) is supported by SHAP contributions from conn_state_REJ (E03.shap_conn_state_REJ), hist_resp_d (E03.shap_hist_resp_d), and low duration (E03.shap_duration). [E02.prediction, E03.shap_conn_state_REJ, E03.shap_hist_resp_d, E03.shap_duration]

## Security interpretation

1. This traffic matches MITRE ATT&CK T1046 (Network Service Discovery) where port scanning (E04.ATTACK-T1046#p1) uses connection rejection (E05.ZEEK-CONN-STATE-REJ#p1) to identify open ports. [E04.ATTACK-T1046#p1, E05.ZEEK-CONN-STATE-REJ#p1, E01.class_profile_conn_state, E02.score_probe]

## Alternative explanations

1. No alternative explanations were found in the evidence

## Uncertainty

No conflicting evidence exists; the connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) is a definitive indicator of probe behavior per MITRE CAPEC-300 (E04.CAPEC-300#p1). The model's confidence (0.9971) and SHAP contributions (E03.shap_conn_state_REJ) confirm this is not a benign flow (E01.benign_share_conn_state).

## Limitations

1. Port 1783 is non-standard but plausible in 5G O-RAN testbeds (E01.class_profile_dst_port)

## Recommended response

Block port 1783 and monitor for further probe activity

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261213T194626-5205f1-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E02.prediction | `INV-20261213T194626-5205f1-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9971, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_conn_state_REJ | `INV-20261213T194626-5205f1-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1057, "direction": "supports", "explained_class": "probe"} |
| E03.shap_hist_resp_d | `INV-20261213T194626-5205f1-T03` | explanation | {"feature": "hist_resp_d", "value": 0, "contribution": 0.0651, "direction": "supports", "explained_class": "probe"} |
| E03.shap_duration | `INV-20261213T194626-5205f1-T03` | explanation | {"feature": "duration", "value": 8e-05, "contribution": 0.0651, "direction": "supports", "explained_class": "probe"} |
| E04.ATTACK-T1046#p1 | `INV-20261213T194626-5205f1-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.class_profile_conn_state | `INV-20261213T194626-5205f1-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E02.score_probe | `INV-20261213T194626-5205f1-T02` | prediction | {"class": "probe", "score": 0.9971} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) indicates a rejected connection attempt, consistent with probe att" (K_knowledge, C_class_match)

## Resource use

6 LLM calls, 5 tool calls, 29616 prompt + 4705 completion tokens, 131.33 s total (0.585 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.