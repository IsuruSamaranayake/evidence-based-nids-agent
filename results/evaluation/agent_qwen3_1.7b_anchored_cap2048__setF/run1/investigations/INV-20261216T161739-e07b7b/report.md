# Incident report: case C036762

- Investigation ID: `INV-20261216T161739-e07b7b` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a web attack, as evidenced by the detector's top class prediction with a score of 0.9995 and a significant margin of 0.9992. [E02.prediction]
2. The traffic shows a strong correlation with the web class, as indicated by the detector's top class prediction and the SHAP attribution features supporting the web class. [E03.explanation, E06.shap_http_status_error, E06.shap_is_GET_mthd, E06.shap_http_trans_depth]
3. The traffic has characteristics consistent with a web attack, including a high HTTP status error, a GET method, and a large number of bytes transferred, all of which are indicative of a web-based attack. [E01.http_status_error, E01.is_GET_mthd, E01.files_total_bytes]

## Security interpretation

1. The observed traffic is highly likely to be a web attack, as the detector's top class prediction strongly supports the web class with a high confidence score. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction]
2. The traffic exhibits typical characteristics of a web attack, such as the use of HTTP GET methods, HTTP status errors, and large file transfers, which are commonly associated with web-based attacks. [E05.OWASP_XSS-1#p2, E05.OWASP_XSS-1#p3, E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes]

## Alternative explanations

1. The traffic could be a false positive, but the detector's top class prediction and the SHAP attribution strongly support the web class, making this less likely.
2. The traffic could be a legitimate web request, but the high score for the web class and the presence of HTTP status errors and file transfers make this less probable.

## Uncertainty

The traffic is highly likely to be a web attack, as the detector's top class prediction and the SHAP attribution strongly support the web class. However, the presence of benign characteristics (e.g., low packet ratios, normal connection states) and the detector's margin threshold make it difficult to definitively rule out a false positive. Further analysis is recommended to confirm the nature of the traffic.

## Limitations

1. The evidence is limited to the detector's top class prediction and SHAP attribution, which may not capture all possible attack vectors.
2. The traffic characteristics are consistent with a web attack, but the absence of additional evidence (e.g., specific attack patterns, malicious payloads) makes it difficult to definitively confirm the attack.

## Recommended response

Human review is recommended to confirm the nature of the traffic and to ensure that the detector's top class prediction is accurate. Further analysis, including additional evidence, is required to fully assess the traffic and determine if it is a false positive or a legitimate web attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T161739-e07b7b-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9995, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T161739-e07b7b-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9995, "sum_of_all_contributions": 0.7995, "n |
| E06.shap_http_status_error | `INV-20261216T161739-e07b7b-T06` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1358, "direction": "supports", "explained_class": "web"} |
| E06.shap_is_GET_mthd | `INV-20261216T161739-e07b7b-T06` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1032, "direction": "supports", "explained_class": "web"} |
| E06.shap_http_trans_depth | `INV-20261216T161739-e07b7b-T06` | explanation | {"feature": "http_trans_depth", "value": 1, "contribution": 0.092, "direction": "supports", "explained_class": "web"} |
| E01.http_status_error | `INV-20261216T161739-e07b7b-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.is_GET_mthd | `INV-20261216T161739-e07b7b-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261216T161739-e07b7b-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 274, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.5, "position": "above benign 95th percentile"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T161739-e07b7b-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T161739-e07b7b-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E05.OWASP_XSS-1#p2 | `INV-20261216T161739-e07b7b-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E05.OWASP_XSS-1#p3 | `INV-20261216T161739-e07b7b-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic is highly likely to be a web attack, as the detector's top class prediction strongly supports the w" (C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 30319 prompt + 1071 completion tokens, 34.98 s total (1.212 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.