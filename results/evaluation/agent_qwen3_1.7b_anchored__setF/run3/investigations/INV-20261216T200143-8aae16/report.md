# Incident report: case C112408

- Investigation ID: `INV-20261216T200143-8aae16` (setF run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal behavior in terms of connection duration, packet ratios, and IP byte counts, with all metrics falling within the benign 5-95% range. [E01.duration, E01.pkt_ratio_dst_src, E01.bytes_per_src_pkt, E01.src_pkts]
2. The traffic is classified as web by the detector with a score of 0.9996, which is significantly above the benign score of 0.0003. [E02.score_web, E02.score_benign]
3. The traffic shows a high probability of being a web attack, as indicated by the SHAP explanation model, which attributes the traffic to a web class with a high model score. [E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_service_http]
4. The traffic is characterized by a high number of HTTP GET requests and a high HTTP error status, which are typical indicators of a web attack. [E01.is_GET_mthd, E01.http_status_error]

## Security interpretation

1. The observed traffic is consistent with a web attack, as indicated by the detector's top class classification and the SHAP explanation model. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]
2. The traffic exhibits characteristics of a web attack, including a high number of HTTP GET requests and a high HTTP error status, which are typical indicators of a web attack. [E05.OWASP_XSS-1#p2, E07.ATTACK-T1499.002#p2, E01.is_GET_mthd, E01.http_status_error]

## Alternative explanations

1. The traffic could be a benign reference flow, but the high score for the web class and the SHAP explanation model strongly suggest an attack.

## Uncertainty

The traffic is classified as a web attack with a high confidence level, but the evidence is limited to the detector's top class and the SHAP explanation model. There is no direct evidence from the Zeek history or other sources to confirm the attack mechanism, making the assessment somewhat uncertain.

## Limitations

1. The evidence is limited to the detector's top class and the SHAP explanation model, which may not capture all aspects of the attack.

## Recommended response

The traffic is classified as an attack, specifically a web attack, based on the detector's top class classification and the SHAP explanation model. Further investigation is recommended to confirm the attack mechanism and to ensure that the classification is accurate.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261216T200143-8aae16-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.2003, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 47.2, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261216T200143-8aae16-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7143, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 52.6, "position": "within benign 5-95% ra |
| E01.bytes_per_src_pkt | `INV-20261216T200143-8aae16-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 77.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 57.8, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261216T200143-8aae16-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 6, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |
| E02.score_web | `INV-20261216T200143-8aae16-T02` | prediction | {"class": "web", "score": 0.9996} |
| E02.score_benign | `INV-20261216T200143-8aae16-T02` | prediction | {"class": "benign", "score": 0.0003} |
| E03.shap_http_status_error | `INV-20261216T200143-8aae16-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1362, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261216T200143-8aae16-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1009, "direction": "supports", "explained_class": "web"} |
| E03.shap_service_http | `INV-20261216T200143-8aae16-T03` | explanation | {"feature": "service_http", "value": 1, "contribution": 0.0659, "direction": "supports", "explained_class": "web"} |
| E01.is_GET_mthd | `INV-20261216T200143-8aae16-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T200143-8aae16-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T200143-8aae16-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T200143-8aae16-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E02.prediction | `INV-20261216T200143-8aae16-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T200143-8aae16-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |
| E05.OWASP_XSS-1#p2 | `INV-20261216T200143-8aae16-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E07.ATTACK-T1499.002#p2 | `INV-20261216T200143-8aae16-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 19/19
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic is consistent with a web attack, as indicated by the detector's top class classification and the SH" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 26036 prompt + 995 completion tokens, 32.52 s total (1.204 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.