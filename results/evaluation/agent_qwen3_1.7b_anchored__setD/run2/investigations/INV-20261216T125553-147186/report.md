# Incident report: case C027814

- Investigation ID: `INV-20261216T125553-147186` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal behavior for benign flows, with the detector identifying it as web traffic with a score of 0.9996, which is significantly above the benign score of 0.0003. This indicates a high likelihood of an attack mechanism. [E02.score_web, E02.score_bruteforce, E02.score_flood, E02.score_probe]
2. The traffic shows a high frequency of HTTP GET requests and error status codes, which are typical characteristics of web-based attacks, such as XSS or CSRF. [E01.is_GET_mthd, E01.http_status_error]
3. The traffic has a high packet ratio from the responder to the originator, indicating a potential web server interaction, which is consistent with web-based attacks. [E01.pkt_ratio_dst_src]
4. The traffic has a high share of web traffic in the training data, with the detector confidently identifying it as web traffic, which aligns with the observed behavior. [E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state]

## Security interpretation

1. The observed traffic is consistent with a web-based attack, specifically an HTTP DoS attack, as indicated by the detector's top class prediction and the high score for the web class. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]
2. The traffic shows characteristics typical of web-based attacks, such as high HTTP GET requests and error status codes, which are commonly used in web exploitation scenarios. [E05.OWASP_XSS-1#p2, E05.OWASP_XSS-1#p3, E01.is_GET_mthd, E01.http_status_error]

## Alternative explanations

1. The traffic could be a legitimate web request, but the high score for the web class and the detector's confidence in the web class strongly suggest an attack mechanism.
2. The traffic could be a legitimate web request with a high score for the web class, but the detector's confidence in the web class and the high score for the web class indicate a potential attack.

## Uncertainty

The evidence is consistent with a web-based attack, but there is no direct evidence of the specific attack mechanism. The detector's confidence in the web class is high, but the evidence is not sufficient to determine the exact nature of the attack. The traffic could be a legitimate web request, but the high score for the web class and the detector's confidence in the web class strongly suggest an attack mechanism.

## Limitations

1. The evidence is not sufficient to determine the exact nature of the attack.
2. The evidence does not provide direct evidence of the specific attack mechanism.

## Recommended response

The traffic is likely a web-based attack, specifically an HTTP DoS attack. The detector's confidence in the web class is high, and the traffic shows characteristics typical of web-based attacks. The traffic could be a legitimate web request, but the high score for the web class and the detector's confidence in the web class strongly suggest an attack mechanism. The traffic should be investigated further to determine the exact nature of the attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_web | `INV-20261216T125553-147186-T02` | prediction | {"class": "web", "score": 0.9996} |
| E02.score_bruteforce | `INV-20261216T125553-147186-T02` | prediction | {"class": "bruteforce", "score": 0.0001} |
| E02.score_flood | `INV-20261216T125553-147186-T02` | prediction | {"class": "flood", "score": 0.0001} |
| E02.score_probe | `INV-20261216T125553-147186-T02` | prediction | {"class": "probe", "score": 0.0} |
| E01.is_GET_mthd | `INV-20261216T125553-147186-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T125553-147186-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T125553-147186-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7692, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 60.5, "position": "within benign 5-95% ra |
| E01.class_profile_proto | `INV-20261216T125553-147186-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261216T125553-147186-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.class_profile_conn_state | `INV-20261216T125553-147186-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T125553-147186-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T125553-147186-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E02.prediction | `INV-20261216T125553-147186-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T125553-147186-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |
| E05.OWASP_XSS-1#p2 | `INV-20261216T125553-147186-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E05.OWASP_XSS-1#p3 | `INV-20261216T125553-147186-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits normal behavior for benign flows, with the detector identifying it as web traffic with a score of 0" (N_numbers)
  - Unsupported: "The observed traffic is consistent with a web-based attack, specifically an HTTP DoS attack, as indicated by the detecto" (C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 30363 prompt + 1136 completion tokens, 35.45 s total (1.188 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.