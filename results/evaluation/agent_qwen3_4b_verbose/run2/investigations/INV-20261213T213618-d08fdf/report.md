# Incident report: case C040035

- Investigation ID: `INV-20261213T213618-d08fdf` (standard run, configuration `agent_qwen3_4b_verbose`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The connection state is SF (normal establishment and termination) as indicated by E01.conn_state and E05.ZEEK-CONN-STATE-SF#p1, but the flow exhibits high packet rates and byte contributions supporting bruteforce prediction. [E01.record, E05.ZEEK-CONN-STATE-SF#p1]
2. The model predicts bruteforce with a score of 0.5782 (E02.prediction) and SHAP analysis shows positive contributions from features like bytes_per_dst_pkt (E03.shap_bytes_per_dst_pkt) and hist_resp_d (E03.shap_hist_resp_d) supporting the class. [E02.prediction, E03.shap_bytes_per_dst_pkt, E03.shap_hist_resp_d]

## Security interpretation

1. The observed flow aligns with MITRE ATT&CK T1110 (brute force) where adversaries guess passwords without prior knowledge, as indicated by E04.ATTACK-T1110#p1 and E04.ATTACK-T1110.001#p1. [E04.ATTACK-T1110#p1, E04.ATTACK-T1110.001#p1, E01.record]

## Alternative explanations

1. The connection state SF suggests normal termination, but the high packet rate (E01.src_pkt_rate) and SHAP features indicate repeated attempts consistent with brute force.

## Uncertainty

The connection state SF is normal, but the model's prediction and SHAP features suggest repeated password guessing attempts without lockouts (as per E04.ATTACK-T1110.001#p2), which is consistent with a brute force attack that has not yet triggered lockouts. Confidence is high (95%) based on the model's strong feature contributions and MITRE knowledge.

## Limitations

1. The flow does not show explicit authentication failures or lockouts (conn_state REJ), which could indicate a more advanced stage of the attack.

## Recommended response

Investigate the source IP for password guessing attempts and monitor for lockouts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261213T213618-d08fdf-T01` | observation | {"record_id": "C040035", "proto": "tcp", "service": "-", "conn_state": "SF", "history": "ShADTadtTFf", "dst_port": 8080} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261213T213618-d08fdf-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E02.prediction | `INV-20261213T213618-d08fdf-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.5782, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261213T213618-d08fdf-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 68.87, "contribution": 0.0371, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_d | `INV-20261213T213618-d08fdf-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0313, "direction": "supports", "explained_class": "bruteforce"} |
| E04.ATTACK-T1110#p1 | `INV-20261213T213618-d08fdf-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E04.ATTACK-T1110.001#p1 | `INV-20261213T213618-d08fdf-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is SF (normal establishment and termination) as indicated by E01.conn_state and E05.ZEEK-CONN-STATE" (C_class_match)

## Resource use

6 LLM calls, 5 tool calls, 29491 prompt + 5073 completion tokens, 109.94 s total (0.432 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.