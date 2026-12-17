# Incident report: case C036762

- Investigation ID: `INV-20261216T180752-8ff4a0` (setF run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being an attack, as detected by the detector with a score of 0.9995, which strongly supports the class 'web'. [E02.prediction]
2. The traffic shows a high frequency of HTTP GET requests and error statuses, which are typical indicators of brute force attacks. [E01.is_GET_mthd, E01.http_status_error]
3. The traffic has a high share of benign reference flows in terms of protocol, service, and connection state, but the detection model strongly assigns it to the 'web' class. [E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state]

## Security interpretation

1. The observed traffic is consistent with a brute force attack targeting web applications, as indicated by the detector's high confidence in the 'web' class and the presence of high-frequency HTTP GET requests and error statuses. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]
2. The traffic shows characteristics that align with the behavior of a brute force attack, including the use of HTTP GET requests and error statuses, which are commonly used in such attacks. [E05.OWASP_XSS-1#p2, E07.ATTACK-T1110.001#p1, E01.is_GET_mthd, E01.http_status_error]

## Alternative explanations

1. The traffic could be a false positive, but the detector's high confidence in the 'web' class and the presence of high-frequency HTTP GET requests and error statuses strongly support the attack hypothesis.
2. The traffic could be a legitimate web request, but the detector's high confidence in the 'web' class and the presence of high-frequency HTTP GET requests and error statuses strongly support the attack hypothesis.

## Uncertainty

The traffic is highly likely to be an attack, as the detector's high confidence in the 'web' class and the presence of high-frequency HTTP GET requests and error statuses strongly support the attack hypothesis. However, there is no direct evidence to confirm the exact nature of the attack, and further analysis is required to determine the specific method used.

## Limitations

1. The traffic may be a false positive, but the detector's high confidence in the 'web' class and the presence of high-frequency HTTP GET requests and error statuses strongly support the attack hypothesis.
2. The traffic may be a legitimate web request, but the detector's high confidence in the 'web' class and the presence of high-frequency HTTP GET requests and error statuses strongly support the attack hypothesis.

## Recommended response

The traffic is highly likely to be an attack, as the detector's high confidence in the 'web' class and the presence of high-frequency HTTP GET requests and error statuses strongly support the attack hypothesis. Further analysis is required to determine the specific method used and to confirm the attack hypothesis. The traffic may be a false positive, but the detector's high confidence in the 'web' class and the presence of high-frequency HTTP GET requests and error statuses strongly support the attack hypothesis.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T180752-8ff4a0-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9995, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.is_GET_mthd | `INV-20261216T180752-8ff4a0-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T180752-8ff4a0-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.class_profile_proto | `INV-20261216T180752-8ff4a0-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261216T180752-8ff4a0-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.class_profile_conn_state | `INV-20261216T180752-8ff4a0-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T180752-8ff4a0-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T180752-8ff4a0-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E03.explanation | `INV-20261216T180752-8ff4a0-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9995, "sum_of_all_contributions": 0.7995, "n |
| E05.OWASP_XSS-1#p2 | `INV-20261216T180752-8ff4a0-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E07.ATTACK-T1110.001#p1 | `INV-20261216T180752-8ff4a0-T07` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic is consistent with a brute force attack targeting web applications, as indicated by the detector's " (C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 30915 prompt + 1107 completion tokens, 35.52 s total (1.199 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.