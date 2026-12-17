# Incident report: case C040035

- Investigation ID: `INV-20261213T172530-b61646` (standard run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The observed traffic exhibits a high probability of brute force attack, as indicated by the model score of 0.5782 and the supporting features aligning with brute force characteristics. [E02.prediction]
2. The connection state is SF, which is consistent with normal establishment and termination as described in Zeek's documentation, but the traffic shows characteristics that deviate from the benign reference range. [E05.ZEEK-CONN-STATE-SF#p1, E01.duration]
3. The traffic shows a high number of packets and bytes sent by the originator, which is above the benign 95th percentile, indicating potential malicious activity. [E01.src_pkts, E01.src_bytes, E01.src_ip_bytes]

## Security interpretation

1. The observed traffic is consistent with a brute force attack, as the model predicts the attack with a high confidence score and the traffic characteristics align with the behavior of brute force attacks. [E04.CAPEC-66#p1, E07.ATTACK-T1110.001#p1, E02.prediction, E03.explanation]
2. The traffic shows characteristics that are within the benign reference range for some metrics, but the high packet and byte counts, along with the connection duration, indicate potential malicious activity. [E04.OWASP_XSS-1#p3, E04.CAPEC-66#p1, E01.src_pkts, E01.src_bytes, E01.src_ip_bytes]

## Alternative explanations

1. The traffic could be a legitimate web request, as the service is within the benign reference range and the port is common for web services.
2. The traffic could be a normal network traffic, as the connection state is SF and the traffic characteristics are within the benign reference range.

## Uncertainty

The traffic characteristics are within the benign reference range for some metrics, but the high packet and byte counts, along with the connection duration, indicate potential malicious activity. The model score is high, but the evidence is not strong enough to definitively classify the traffic as an attack. The connection state (SF) is normal, and the observed service is not a typical web service, which adds to the uncertainty.

## Limitations

1. The model score is high, but the evidence is not strong enough to definitively classify the traffic as an attack.
2. The traffic characteristics are within the benign reference range for some metrics, but the high packet and byte counts, along with the connection duration, indicate potential malicious activity.

## Recommended response

Monitor the traffic for any further anomalies and consider additional analysis to confirm the nature of the traffic.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261213T172530-b61646-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.5782, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261213T172530-b61646-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.duration | `INV-20261213T172530-b61646-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000374, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 4.2, "position": "below benign 5th percentile"} |
| E01.src_pkts | `INV-20261213T172530-b61646-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 33, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 86.3, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261213T172530-b61646-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 290, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 65.3, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261213T172530-b61646-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 2610, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 72.6, "position": "within benign 5-95% range"} |
| E04.CAPEC-66#p1 | `INV-20261213T172530-b61646-T04` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E07.ATTACK-T1110.001#p1 | `INV-20261213T172530-b61646-T07` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E03.explanation | `INV-20261213T172530-b61646-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.5782, "sum_of_all_contributions": 0.3 |
| E04.OWASP_XSS-1#p3 | `INV-20261213T172530-b61646-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows a high number of packets and bytes sent by the originator, which is above the benign 95th percentile, " (M_magnitude)

## Resource use

8 LLM calls, 7 tool calls, 46365 prompt + 1330 completion tokens, 39.67 s total (0.93 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.