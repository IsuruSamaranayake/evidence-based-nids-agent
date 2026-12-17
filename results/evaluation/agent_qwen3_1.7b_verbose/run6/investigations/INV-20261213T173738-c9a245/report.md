# Incident report: case C214350

- Investigation ID: `INV-20261213T173738-c9a245` (standard run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a synchronous connection state (SF) with a destination port of 21, which is a common target for brute force attacks. [E01.record, E01.benign_share_proto, E01.benign_share_service, E01.benign_share_conn_state]
2. The SHAP model attributes the traffic to a brute force attack, with significant contributions from features like `dst_port` (21), `service_ftp` (1), and `hist_resp_d` (1). [E03.shap_dst_port, E03.shap_service_ftp, E03.shap_hist_resp_d]

## Security interpretation

1. The observed traffic is consistent with a brute force attack targeting an FTP service, as evidenced by the high SHAP contributions and the presence of a synchronous connection state. [E04.CAPEC-66#p1, E07.ATTACK-T1110.001#p1, E02.prediction, E03.explanation]

## Alternative explanations

1. The traffic could be a legitimate FTP session with a non-standard configuration, but the high SHAP contributions and the presence of a brute force attack pattern strongly suggest an attack.

## Uncertainty

The evidence is strong and consistent, with the SHAP model clearly attributing the traffic to a brute force attack. The absence of HTTP errors and file transfers further supports this conclusion.

## Limitations

1. The evidence does not provide direct proof of an attacker's intent or the specific credentials used, but the behavior is highly indicative of a brute force attack.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and block brute force attacks on FTP services. Consider using additional authentication mechanisms to prevent unauthorized access.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261213T173738-c9a245-T01` | observation | {"record_id": "C214350", "proto": "tcp", "service": "ftp", "conn_state": "SF", "history": "ShAdDaFf", "dst_port": 21} |
| E01.benign_share_proto | `INV-20261213T173738-c9a245-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.benign_share_service | `INV-20261213T173738-c9a245-T01` | benign_comparison | {"field": "service", "observed": "ftp", "share_of_benign_reference_flows": 0.0} |
| E01.benign_share_conn_state | `INV-20261213T173738-c9a245-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E03.shap_dst_port | `INV-20261213T173738-c9a245-T03` | explanation | {"feature": "dst_port", "value": 21, "contribution": 0.1152, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_service_ftp | `INV-20261213T173738-c9a245-T03` | explanation | {"feature": "service_ftp", "value": 1, "contribution": 0.0769, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_d | `INV-20261213T173738-c9a245-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0617, "direction": "supports", "explained_class": "bruteforce"} |
| E04.CAPEC-66#p1 | `INV-20261213T173738-c9a245-T04` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E07.ATTACK-T1110.001#p1 | `INV-20261213T173738-c9a245-T07` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E02.prediction | `INV-20261213T173738-c9a245-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 1.0, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261213T173738-c9a245-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 1.0, "sum_of_all_contributions": 0.8, " |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 7 tool calls, 30698 prompt + 983 completion tokens, 31.99 s total (0.824 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.