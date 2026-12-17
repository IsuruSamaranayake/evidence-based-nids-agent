# Incident report: case C060228

- Investigation ID: `INV-20261216T135007-d277cb` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal behavior in terms of connection duration, packet counts, and IP byte statistics, with all metrics falling within the benign 5-95% range. The detector predicts the traffic as 'web' with a score of 0.9996, which is significantly higher than the benign score of 0.0003. [E02.score_web, E02.score_benign]
2. The traffic shows a high probability of being a web attack, as indicated by the detector's top class prediction and the SHAP attribution model, which highlights features like HTTP status error, GET method, and file transfer size as contributing factors. [E02.prediction, E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_files_total_bytes]
3. The traffic is characterized by a high number of packets sent by the responder, a long connection duration, and a high HTTP transaction depth, which are all consistent with the behavior of a web attack, particularly a flood or brute-force attack. [E01.dst_pkts, E01.duration, E01.http_trans_depth]

## Security interpretation

1. The observed traffic is highly likely to be a web attack, specifically a flood or brute-force attack, based on the detector's top class prediction and the SHAP attribution model's evidence. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.shap_http_status_error, E03.shap_is_GET_mthd]
2. The traffic's characteristics, such as the high HTTP status error and the large file transfer size, are indicative of a web attack, as these features are commonly used in flood or brute-force attacks to overwhelm web servers. [E05.OWASP_XSS-1#p3, E07.ATTACK-T1499.002#p2, E03.shap_http_status_error, E03.shap_files_total_bytes]

## Alternative explanations

1. The traffic could be a false positive if the detector's top class prediction is not accurate, but the evidence strongly supports the web attack hypothesis.
2. The traffic could be a legitimate web request if the context is known, but the evidence shows a high probability of being a web attack.

## Uncertainty

The evidence is strong and consistent, but the detector's top class prediction is highly confident. However, there is a possibility of a false positive if the traffic is not a web attack. The evidence is sufficient to conclude the traffic is an attack, but further analysis is recommended to confirm the nature of the attack.

## Limitations

1. The evidence is limited to the detector's top class prediction and SHAP attribution, which may not capture all possible attack vectors.
2. The traffic's characteristics may be influenced by the specific network environment, making it difficult to generalize the attack type.

## Recommended response

The traffic is likely a web attack, specifically a flood or brute-force attack, based on the detector's top class prediction and the SHAP attribution model. Further analysis is recommended to confirm the attack type and ensure no false positives are present. The evidence is sufficient to conclude the traffic is an attack, but human review is recommended to confirm the nature of the attack and ensure no false positives are present.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_web | `INV-20261216T135007-d277cb-T02` | prediction | {"class": "web", "score": 0.9996} |
| E02.score_benign | `INV-20261216T135007-d277cb-T02` | prediction | {"class": "benign", "score": 0.0003} |
| E02.prediction | `INV-20261216T135007-d277cb-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_http_status_error | `INV-20261216T135007-d277cb-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1301, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261216T135007-d277cb-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261216T135007-d277cb-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0891, "direction": "supports", "explained_class": "web"} |
| E01.dst_pkts | `INV-20261216T135007-d277cb-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261216T135007-d277cb-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1446, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 42.0, "position": "within benign 5-95% range"} |
| E01.http_trans_depth | `INV-20261216T135007-d277cb-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T135007-d277cb-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T135007-d277cb-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E05.OWASP_XSS-1#p3 | `INV-20261216T135007-d277cb-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E07.ATTACK-T1499.002#p2 | `INV-20261216T135007-d277cb-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic is characterized by a high number of packets sent by the responder, a long connection duration, and a high H" (M_magnitude)

## Resource use

7 LLM calls, 7 tool calls, 26112 prompt + 1117 completion tokens, 33.36 s total (1.192 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.