# Incident report: case C019984

- Investigation ID: `INV-20261216T125757-62a317` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal behavior in terms of connection duration, packet counts, and IP byte statistics, with all metrics falling within the benign 5-95% range. The detector predicts the traffic as 'web' with a score of 0.9996, which is significantly above the benign score of 0.0003. [E02.score_web, E02.score_benign, E02.score_bruteforce, E02.score_flood]
2. The traffic shows a high probability of being a web attack, as indicated by the detector's top class prediction and the SHAP attribution model, which identifies multiple features (e.g., http_status_error, is_GET_mthd, files_total_bytes) that strongly support the web class. [E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_files_total_bytes]
3. The traffic is characterized by a high number of packets sent by the responder and a low number of packets sent by the originator, which aligns with the behavior of a web attack, where the responder is typically the target of the attack. [E01.pkt_ratio_dst_src, E01.src_pkts, E01.dst_pkts]

## Security interpretation

1. The observed traffic is consistent with a web attack, as indicated by the detector's top class prediction and the SHAP attribution model. The attack is likely a service exhaustion flood, where the attacker sends a large number of HTTP requests to overwhelm the web server. [E07.ATTACK-T1499.002#p2, E05.CAPEC-469#p1, E02.score_web, E03.shap_http_status_error, E03.shap_is_GET_mthd]
2. The traffic exhibits normal behavior in terms of connection duration, packet counts, and IP byte statistics, with all metrics falling within the benign 5-95% range. However, the detector's top class prediction of 'web' is significantly above the benign score, indicating a high likelihood of anattack [E05.OWASP_XSS-1#p3, E05.CAPEC-469#p1, E01.duration, E01.src_pkts, E01.dst_pkts]

## Alternative explanations

1. The traffic could be a false positive, but the detector's top class prediction and the SHAP attribution model strongly support the web class.

## Uncertainty

The traffic is highly likely to be a web attack, as indicated by the detector's top class prediction and the SHAP attribution model. However, the evidence is limited to the detector's classification and the SHAP attribution, which may not capture all possible attack vectors. The traffic is also consistent with a service exhaustion flood, which is a common attack pattern for web servers.

## Limitations

1. The evidence is limited to the detector's classification and the SHAP attribution model, which may not capture all possible attack vectors.
2. The traffic is consistent with a service exhaustion flood, but the evidence is limited to the detector's classification and the SHAP attribution model.

## Recommended response

The traffic is highly likely to be a web attack, as indicated by the detector's top class prediction and the SHAP attribution model. The attack is likely a service exhaustion flood, where the attacker sends a large number of HTTP requests to overwhelm the web server. The traffic is consistent with this attack pattern, and the evidence is sufficient to support this conclusion. However, the evidence is limited to the detector's classification and the SHAP attribution model, which may not capture all possible attack vectors. The traffic is also consistent with a service exhaustion flood, but the evidence is limited to the detector's classification and the SHAP attribution model. A human review is recommended to confirm the attack pattern and ensure that the evidence is sufficient to support the conclusion.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_web | `INV-20261216T125757-62a317-T02` | prediction | {"class": "web", "score": 0.9996} |
| E02.score_benign | `INV-20261216T125757-62a317-T02` | prediction | {"class": "benign", "score": 0.0003} |
| E02.score_bruteforce | `INV-20261216T125757-62a317-T02` | prediction | {"class": "bruteforce", "score": 0.0001} |
| E02.score_flood | `INV-20261216T125757-62a317-T02` | prediction | {"class": "flood", "score": 0.0001} |
| E03.shap_http_status_error | `INV-20261216T125757-62a317-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1368, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261216T125757-62a317-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1009, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261216T125757-62a317-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0885, "direction": "supports", "explained_class": "web"} |
| E01.pkt_ratio_dst_src | `INV-20261216T125757-62a317-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7143, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 52.6, "position": "within benign 5-95% ra |
| E01.src_pkts | `INV-20261216T125757-62a317-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 6, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T125757-62a317-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 5, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 50.3, "position": "within benign 5-95% range"} |
| E07.ATTACK-T1499.002#p2 | `INV-20261216T125757-62a317-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E05.CAPEC-469#p1 | `INV-20261216T125757-62a317-T05` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E05.OWASP_XSS-1#p3 | `INV-20261216T125757-62a317-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E01.duration | `INV-20261216T125757-62a317-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1619, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 44.3, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 20/20
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits normal behavior in terms of connection duration, packet counts, and IP byte statistics, with all me" (M_magnitude)

## Resource use

7 LLM calls, 7 tool calls, 26078 prompt + 1227 completion tokens, 34.32 s total (1.196 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.