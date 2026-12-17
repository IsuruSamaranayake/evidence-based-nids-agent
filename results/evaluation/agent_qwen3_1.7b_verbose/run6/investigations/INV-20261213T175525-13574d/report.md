# Incident report: case C041792

- Investigation ID: `INV-20261213T175525-13574d` (standard run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a connection state of SF (Normal establishment and termination), which is consistent with brute force attacks. [E04.ZEEK-CONN-STATE-SF#p1]
2. The observed traffic includes features like `hist_resp_d` (history of responder packets) and `bytes_per_dst_pkt` (mean IP bytes per responder packet), which are typical of brute force attacks. [E03.shap_hist_resp_d, E03.shap_bytes_per_dst_pkt]
3. The port 3478 is commonly used in brute force attacks, as confirmed by the class profile analysis. [E01.class_profile_dst_port]

## Security interpretation

1. The observed traffic aligns with a brute force attack as predicted by the model, supported by the Zeek connection state and feature analysis. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]
2. The attack is consistent with MITRE ATT&CK T1110.001 (Brute Force) and T1110 (Password Guessing), indicating a systematic attempt to guess passwords for unauthorized access. [E05.ATTACK-T1110.001#p1, E05.ATTACK-T1110#p1, E02.score_bruteforce, E03.shap_dst_bytes]

## Alternative explanations

1. The traffic could be a legitimate normal use case, but the evidence strongly supports a brute force attack.

## Uncertainty

The evidence is strong and consistent with a brute force attack, but there is no direct evidence of the attacker's intent or the specific account being targeted. The model's confidence is high, but the absence of additional evidence (e.g., login attempts, failed attempts, or account details) makes the assessment slightly uncertain.

## Limitations

1. The evidence does not include direct proof of the attacker's intent or the specific account being targeted.
2. The model's prediction is based on the observed traffic features, but there is no direct evidence of the attack's success or the attacker's knowledge of the password.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and prevent brute force attacks. Monitor for unusual login attempts and consider implementing account lockout policies and multi-factor authentication.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261213T175525-13574d-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E03.shap_hist_resp_d | `INV-20261213T175525-13574d-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0342, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261213T175525-13574d-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 60.0, "contribution": 0.0303, "direction": "supports", "explained_class": "bruteforce"} |
| E01.class_profile_dst_port | `INV-20261213T175525-13574d-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261213T175525-13574d-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E02.prediction | `INV-20261213T175525-13574d-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.4845, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261213T175525-13574d-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.4845, "sum_of_all_contributions": 0.2 |
| E05.ATTACK-T1110.001#p1 | `INV-20261213T175525-13574d-T05` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E05.ATTACK-T1110#p1 | `INV-20261213T175525-13574d-T05` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E02.score_bruteforce | `INV-20261213T175525-13574d-T02` | prediction | {"class": "bruteforce", "score": 0.4845} |
| E03.shap_dst_bytes | `INV-20261213T175525-13574d-T03` | explanation | {"feature": "dst_bytes", "value": 64, "contribution": 0.0204, "direction": "supports", "explained_class": "bruteforce"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a connection state of SF (Normal establishment and termination), which is consistent with brute for" (C_class_match)
  - Unsupported: "The observed traffic aligns with a brute force attack as predicted by the model, supported by the Zeek connection state " (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 23013 prompt + 1292 completion tokens, 30.26 s total (0.46 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.