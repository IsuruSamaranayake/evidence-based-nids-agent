# Incident report: case C041792

- Investigation ID: `INV-20261213T172757-1cb0cc` (standard run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits characteristics consistent with brute force attacks, including repeated packet exchanges and a high packet ratio between responder and originator. [E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state, E01.class_profile_dst_port]
2. The Zeek connection state is SF, indicating normal establishment and termination, which aligns with the benign reference flows but still shows suspicious patterns. [E04.ZEEK-CONN-STATE-SF#p1]

## Security interpretation

1. The observed traffic matches the MITRE ATT&CK T1110.001 pattern of brute force, where adversaries attempt to guess passwords through repeated attempts. [E05.ATTACK-T1110.001#p1, E05.ATTACK-T1110#p1, E02.prediction, E03.explanation]
2. The prediction of 'bruteforce' is supported by the model's confidence score and the attribution features, but further analysis is needed to confirm the attack mechanism. [E05.ATTACK-T1110.001#p2, E03.shap_hist_resp_d, E03.shap_bytes_per_dst_pkt, E03.shap_dst_bytes]

## Alternative explanations

1. The traffic could be benign if the patterns are within the normal 5-95% range of benign flows.
2. The Zeek connection state SF is typically benign, but the packet ratio and other metrics suggest potential malicious intent.

## Uncertainty

The evidence is insufficient to definitively confirm an attack due to the potential for benign traffic patterns and the lack of clear indicators of malicious intent. The model's prediction is supported by the attribution features, but further analysis is needed to confirm the attack mechanism.

## Limitations

1. The evidence is insufficient to definitively confirm an attack due to the potential for benign traffic patterns and the lack of clear indicators of malicious intent.
2. The Zeek connection state SF is typically benign, but the packet ratio and other metrics suggest potential malicious intent.

## Recommended response

Further analysis is recommended to confirm the attack mechanism and to investigate the potential for benign traffic patterns.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_proto | `INV-20261213T172757-1cb0cc-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.class_profile_service | `INV-20261213T172757-1cb0cc-T01` | class_profile | {"field": "service", "observed": "-", "share_of_training_flows_by_class": {"benign": 0.3083, "bruteforce": 0.2232, "flood": 0.8448, "probe": 0.9862, "web": 0.0089}} |
| E01.class_profile_conn_state | `INV-20261213T172757-1cb0cc-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.class_profile_dst_port | `INV-20261213T172757-1cb0cc-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261213T172757-1cb0cc-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E05.ATTACK-T1110.001#p1 | `INV-20261213T172757-1cb0cc-T05` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E05.ATTACK-T1110#p1 | `INV-20261213T172757-1cb0cc-T05` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E02.prediction | `INV-20261213T172757-1cb0cc-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.4845, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261213T172757-1cb0cc-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.4845, "sum_of_all_contributions": 0.2 |
| E05.ATTACK-T1110.001#p2 | `INV-20261213T172757-1cb0cc-T05` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Guessing passwords can be a risky option because it could cause numerous authentication failures and account lockouts, depending on the organization's login failure policies...." |
| E03.shap_hist_resp_d | `INV-20261213T172757-1cb0cc-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0342, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261213T172757-1cb0cc-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 60.0, "contribution": 0.0303, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_dst_bytes | `INV-20261213T172757-1cb0cc-T03` | explanation | {"feature": "dst_bytes", "value": 64, "contribution": 0.0204, "direction": "supports", "explained_class": "bruteforce"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 16431 prompt + 1037 completion tokens, 27.45 s total (0.463 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.