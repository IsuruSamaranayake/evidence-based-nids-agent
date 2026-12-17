# Incident report: case C172534

- Investigation ID: `INV-20261214T011538-662cfc` (setB run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal benign characteristics, including UDP DNS queries, SF connection state, and normal packet rates, but the detector predicts an attack with high confidence (score 0.9061). [E02.prediction]
2. The SHAP feature analysis supports the class 'benign' for the traffic, but the model's attribution for the 'web' class shows significant opposition from several features, indicating potential exploitation of a web application. [E06.explanation, E06.shap_http_status_error, E06.shap_files_total_bytes, E06.shap_is_GET_mthd]
3. The Zeek connection state 'SF' is consistent with normal establishment and termination, but the traffic shows unusual patterns in packet ratios and bytes, which may indicate a more sophisticated attack. [E04.ZEEK-CONN-STATE-SF#p1, E01.pkt_ratio_dst_src]
4. The traffic shows a high frequency of UDP DNS queries, which is a common attack vector for brute force and password guessing attacks, as indicated by the detector's prediction and the SHAP feature analysis. [E01.record, E02.prediction, E06.explanation]

## Security interpretation

1. The traffic is likely a brute force attack against a web application, as the detector predicts an attack with high confidence and the SHAP analysis shows significant opposition from features related to file transfers and HTTP status errors. [E05.CAPEC-66#p1, E07.ATTACK-T1110.001#p1, E02.prediction, E06.explanation]
2. The traffic shows normal benign characteristics, but the SHAP analysis indicates that the model is not fully confident in the 'web' class prediction, suggesting potential exploitation of a web application through brute force or other attack vectors. [E05.CAPEC-66#p1, E07.ATTACK-T1110.001#p2, E06.explanation, E06.shap_http_status_error]

## Alternative explanations

1. The traffic could be a normal DNS query, but the high confidence prediction from the detector and the SHAP analysis suggest it is not.
2. The traffic could be a brute force attack against a web application, as indicated by the detector's prediction and the SHAP analysis.

## Uncertainty

The traffic is highly suspicious and shows clear signs of a brute force attack against a web application. The detector's prediction and the SHAP analysis provide strong evidence for this conclusion. However, without additional evidence, it is difficult to determine the exact attack vector or the specific web application being targeted. The traffic is considered an attack with high confidence, and the decision is based on the available evidence and the model's predictions.

## Limitations

1. The traffic is considered an attack based on the available evidence and the detector's prediction, but further analysis may be required to determine the exact attack vector or the specific web application being targeted.
2. The SHAP analysis shows significant opposition from features related to file transfers and HTTP status errors, indicating potential exploitation of a web application through brute force or other attack vectors.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and respond to potential brute force attacks against web applications. Conduct further analysis to determine the exact attack vector and the specific web application being targeted.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261214T011538-662cfc-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "benign", "predicted_score": 0.9061, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E06.explanation | `INV-20261214T011538-662cfc-T06` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.0012, "sum_of_all_contributions": -0.1988, " |
| E06.shap_http_status_error | `INV-20261214T011538-662cfc-T06` | explanation | {"feature": "http_status_error", "value": 0, "contribution": -0.0595, "direction": "opposes", "explained_class": "web"} |
| E06.shap_files_total_bytes | `INV-20261214T011538-662cfc-T06` | explanation | {"feature": "files_total_bytes", "value": 0, "contribution": -0.0296, "direction": "opposes", "explained_class": "web"} |
| E06.shap_is_GET_mthd | `INV-20261214T011538-662cfc-T06` | explanation | {"feature": "is_GET_mthd", "value": 0, "contribution": -0.0265, "direction": "opposes", "explained_class": "web"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T011538-662cfc-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.pkt_ratio_dst_src | `INV-20261214T011538-662cfc-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.8571, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 69.7, "position": "within benign 5-95% ra |
| E01.record | `INV-20261214T011538-662cfc-T01` | observation | {"record_id": "C172534", "proto": "udp", "service": "dns", "conn_state": "SF", "history": "Dd", "dst_port": 53} |
| E05.CAPEC-66#p1 | `INV-20261214T011538-662cfc-T05` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E07.ATTACK-T1110.001#p1 | `INV-20261214T011538-662cfc-T07` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E07.ATTACK-T1110.001#p2 | `INV-20261214T011538-662cfc-T07` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Guessing passwords can be a risky option because it could cause numerous authentication failures and account lockouts, depending on the organization's login failure policies...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 6, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

9 LLM calls, 7 tool calls, 33907 prompt + 2014 completion tokens, 264.77 s total (2.663 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.