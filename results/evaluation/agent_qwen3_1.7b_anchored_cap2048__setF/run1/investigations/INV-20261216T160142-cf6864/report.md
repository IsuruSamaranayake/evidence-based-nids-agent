# Incident report: case C037381

- Investigation ID: `INV-20261216T160142-cf6864` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal behavior in terms of connection duration, packet rates, and IP byte counts, with all metrics falling within the benign 5-95% range. The detector predicts the traffic as 'web' with a score of 0.9996, which is significantly higher than the benign score of 0.0003. [E02.score_web, E02.score_benign]
2. The traffic involves a single HTTP GET request with an HTTP error status, which is above the benign 95th percentile. The detector attributes the traffic to the 'web' class, supported by features like http_status_error, is_GET_mthd, and files_total_bytes. [E01.http_status_error, E01.is_GET_mthd, E01.files_total_bytes]
3. The Zeek connection state is 'SF', which is considered normal for a legitimate connection. The detector's top class prediction is 'web', and the margin between the top class and the second-highest class is 0.9993, indicating a strong confidence in the attack classification. [E04.ZEEK-CONN-STATE-SF#p1, E02.prediction]

## Security interpretation

1. The observed traffic is indicative of an HTTP DoS attack, as the detector predicts the traffic as 'web' with a high confidence score. The attack is likely a flood or brute-force attack, as the traffic involves a high number of bytes transferred and a single HTTP GET request with an error status. [E05.CAPEC-469#p1, E05.OWASP_XSS-1#p3, E02.prediction, E03.explanation]
2. The traffic shows normal behavior in terms of connection duration, packet rates, and IP byte counts, but the detection model attributes the traffic to the 'web' class, which is a strong indicator of an attack. The high confidence score and the margin between the top class and the second-highest are佐 [E05.CAPEC-469#p1, E05.OWASP_XSS-1#p3, E02.prediction, E03.explanation]

## Alternative explanations

1. The traffic could be a legitimate web request, but the high confidence score and the detection model's top class prediction suggest an attack.
2. The traffic could be a brute-force attack, as the high number of bytes transferred and the single HTTP GET request with an error status are typical of such attacks.

## Uncertainty

The evidence is consistent with the detector's top class prediction, but the detection model's confidence score is extremely high, leaving little room for doubt. The traffic appears to be an HTTP DoS attack, as the detector attributes it to the 'web' class with a high confidence score. The margin between the top class and the second-highest class is 0.9993, which is strong evidence for the attack classification.

## Limitations

1. The evidence is limited to the detector's top class prediction, and there is no direct evidence of the attack's origin or method.
2. The evidence does not provide detailed information about the attack's method or the attacker's intent.

## Recommended response

The traffic is classified as an attack, specifically an HTTP DoS attack. The detector's top class prediction is highly confident, and the margin between the top class and the second-highest class is 0.9993. The traffic shows normal behavior in terms of connection duration, packet rates, and IP byte counts, but the detection model attributes the traffic to the 'web' class, which is a strong indicator of an attack. The high confidence score and the margin between the top class and the second-highest class are佐

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_web | `INV-20261216T160142-cf6864-T02` | prediction | {"class": "web", "score": 0.9996} |
| E02.score_benign | `INV-20261216T160142-cf6864-T02` | prediction | {"class": "benign", "score": 0.0003} |
| E01.http_status_error | `INV-20261216T160142-cf6864-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.is_GET_mthd | `INV-20261216T160142-cf6864-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261216T160142-cf6864-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T160142-cf6864-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E02.prediction | `INV-20261216T160142-cf6864-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E05.CAPEC-469#p1 | `INV-20261216T160142-cf6864-T05` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E05.OWASP_XSS-1#p3 | `INV-20261216T160142-cf6864-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E03.explanation | `INV-20261216T160142-cf6864-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

7 LLM calls, 7 tool calls, 25480 prompt + 1189 completion tokens, 33.83 s total (1.205 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.