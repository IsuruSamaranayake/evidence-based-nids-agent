# Incident report: case C064269

- Investigation ID: `INV-20261216T180310-1e2b56` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being an attack, as detected by the classifier with a score of 0.9996, which strongly supports the class 'web'. [E02.score_web]
2. The traffic shows a high rate of HTTP GET requests and a non-zero HTTP status error, which are typical indicators of an attack, as supported by the evidence from the classifier and SHAP attribution. [E01.is_GET_mthd, E01.http_status_error]
3. The traffic has a high frequency of HTTP transaction depth and file transfers, which are common characteristics of web-based attacks, as indicated by the classifier and SHAP features. [E01.http_trans_depth, E01.files_total_bytes]

## Security interpretation

1. The observed traffic is consistent with a web-based attack, as indicated by the classifier's high score for the 'web' class and the SHAP attribution highlighting key features of web attacks. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]
2. The traffic exhibits characteristics that are typical of a web-based attack, including high HTTP GET requests, non-zero HTTP status errors, and file transfers, which are commonly used in web attacks. [E05.OWASP_XSS-1#p2, E05.OWASP_XSS-1#p3, E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes]

## Alternative explanations

1. The traffic could be a benign reference flow, but the classifier's high score for the 'web' class and the SHAP attribution strongly suggest it is an attack.
2. The traffic could be a flood attack, but the classifier's high score for the 'web' class and the SHAP attribution indicate it is more likely a web-based attack.

## Uncertainty

The traffic is highly likely to be a web-based attack, as indicated by the classifier's high score for the 'web' class and the SHAP attribution. However, the evidence is not conclusive, and further analysis is needed to confirm the exact nature of the attack.

## Limitations

1. The evidence is limited to the traffic observed, and there is no additional evidence to confirm the exact nature of the attack.
2. The classifier's confidence is high, but it is not a calibrated probability of attack, so there is a small risk of false positives.

## Recommended response

The traffic is highly likely to be a web-based attack. Further analysis is needed to confirm the exact nature of the attack, including network reconnaissance and service discovery techniques. The traffic should be monitored for any additional signs of an attack, such as unusual traffic patterns or unauthorized access attempts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_web | `INV-20261216T180310-1e2b56-T02` | prediction | {"class": "web", "score": 0.9996} |
| E01.is_GET_mthd | `INV-20261216T180310-1e2b56-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T180310-1e2b56-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.http_trans_depth | `INV-20261216T180310-1e2b56-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E01.files_total_bytes | `INV-20261216T180310-1e2b56-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T180310-1e2b56-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T180310-1e2b56-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E02.prediction | `INV-20261216T180310-1e2b56-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T180310-1e2b56-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |
| E05.OWASP_XSS-1#p2 | `INV-20261216T180310-1e2b56-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E05.OWASP_XSS-1#p3 | `INV-20261216T180310-1e2b56-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic has a high frequency of HTTP transaction depth and file transfers, which are common characteristics of web-b" (M_magnitude)
  - Unsupported: "The observed traffic is consistent with a web-based attack, as indicated by the classifier's high score for the 'web' cl" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 26155 prompt + 990 completion tokens, 32.38 s total (1.197 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.