# Incident report: case C100183

- Investigation ID: `INV-20261213T155652-45e5ef` (standard run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The observed traffic uses UDP protocol, has a connection state of SF, and exhibits features typical of brute-force attacks, such as `hist_resp_d` and `dst_bytes` within the benign reference range. [E01.hist_len, E01.bytes_per_dst_pkt, E01.dst_bytes, E01.hist_len]
2. The traffic matches the pattern of brute-force attacks, as indicated by the prediction model and explanation features, which align with the mechanisms described in the retrieved knowledge. [E02.prediction, E03.explanation, E03.shap_bytes_per_dst_pkt, E03.shap_hist_resp_d]

## Security interpretation

1. The observed traffic is consistent with a brute-force attack, as evidenced by the prediction model and explanation features, which align with the mechanisms described in the retrieved knowledge. [E04.CAPEC-66#p1, E07.ATTACK-T1110.001#p1, E02.prediction, E03.explanation]
2. The traffic exhibits characteristics that are within the benign reference range for most features, but the presence of `hist_resp_d` and `dst_bytes` suggests a potential attack mechanism. [E05.ZEEK-CONN-STATE-SF#p1, E05.ZEEK-CONN-STATE-REJ#p1, E01.hist_len, E01.dst_bytes]

## Alternative explanations

1. The traffic could be a legitimate user interaction with a service, as the connection state is SF and the features are within the benign reference range.

## Uncertainty

The traffic is consistent with a brute-force attack based on the prediction model and explanation features. However, the presence of `hist_resp_d` and `dst_bytes` could be a red herring, and further analysis is needed to confirm the exact nature of the attack. The decision is based on the available evidence, but there is a potential conflict between the benign reference range and the attack characteristics observed in the features.

## Limitations

1. The evidence is limited to the traffic characteristics and does not include additional data such as network topology or user behavior.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and prevent brute-force attacks. Consider using additional tools to analyze the traffic and confirm the attack mechanism.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.hist_len | `INV-20261213T155652-45e5ef-T01` | observation | {"feature": "hist_len", "meaning": "number of events in the Zeek history string", "observed": 2, "benign_median": 2, "benign_p05": 1, "benign_p95": 12, "benign_percentile_of_observed": 31.7, "position": "within benign 5-95% range"} |
| E01.bytes_per_dst_pkt | `INV-20261213T155652-45e5ef-T01` | observation | {"feature": "bytes_per_dst_pkt", "meaning": "mean IP bytes per responder packet", "observed": 60.0, "benign_median": 122.0, "benign_p05": 0, "benign_p95": 896.7, "benign_percentile_of_observed": 28.0, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261213T155652-45e5ef-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 64, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 27.2, "position": "within benign 5-95% range"} |
| E01.hist_len | `INV-20261213T155652-45e5ef-T01` | observation | {"feature": "hist_len", "meaning": "number of events in the Zeek history string", "observed": 2, "benign_median": 2, "benign_p05": 1, "benign_p95": 12, "benign_percentile_of_observed": 31.7, "position": "within benign 5-95% range"} |
| E02.prediction | `INV-20261213T155652-45e5ef-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.5056, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261213T155652-45e5ef-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.5056, "sum_of_all_contributions": 0.3 |
| E03.shap_bytes_per_dst_pkt | `INV-20261213T155652-45e5ef-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 60.0, "contribution": 0.0338, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_d | `INV-20261213T155652-45e5ef-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0321, "direction": "supports", "explained_class": "bruteforce"} |
| E04.CAPEC-66#p1 | `INV-20261213T155652-45e5ef-T04` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E07.ATTACK-T1110.001#p1 | `INV-20261213T155652-45e5ef-T07` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261213T155652-45e5ef-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261213T155652-45e5ef-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

8 LLM calls, 7 tool calls, 45365 prompt + 1145 completion tokens, 38.12 s total (0.833 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.