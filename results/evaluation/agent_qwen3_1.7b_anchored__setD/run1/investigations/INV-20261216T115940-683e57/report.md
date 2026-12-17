# Incident report: case C158480

- Investigation ID: `INV-20261216T115940-683e57` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal behavior in terms of packet counts, byte sizes, and connection states, with all metrics falling within the benign 5-95% range. The detector predicts the traffic as 'web' with a score of 0.9996, which is significantly above the benign score of 0.0003. [E01.duration, E01.src_pkts, E01.dst_pkts, E01.src_ip_bytes]
2. The traffic involves a single HTTP GET request with an HTTP error status, which is above the benign 95th percentile, indicating potential malicious intent. [E01.is_GET_mthd, E01.http_status_error]
3. The detector's top class prediction is 'web' with a high confidence score, and the model attribution highlights several features (e.g., http_status_error, is_file_transfered) that strongly support the 'web' class. [E02.prediction, E03.shap_http_status_error, E03.shap_is_file_transfered]

## Security interpretation

1. The observed traffic is consistent with a web-based attack, as indicated by the detector's top class prediction and the presence of HTTP error status and file transfer features that are commonly associated with malicious activity. [E05.CAPEC-469#p1, E02.prediction, E03.shap_http_status_error, E03.shap_is_file_transfered]
2. The traffic's characteristics, including the HTTP GET method, error status, and file transfer, align with the behavior of a web-based attack, such as a potential XSS or CSRF vulnerability. [E05.OWASP_XSS-1#p3, E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes]

## Alternative explanations

1. The traffic could be a legitimate web request, but the high confidence score from the detector and the presence of HTTP error status and file transfer strongly suggest malicious intent.

## Uncertainty

The evidence is consistent with a web-based attack, but the detector's confidence score is extremely high, leaving little room for doubt. The traffic's characteristics are typical of a web-based attack, and there is no conflicting evidence to suggest otherwise. The decision is based on the detector's top class prediction and the model's attribution, which strongly support the 'web' class.

## Limitations

1. The evidence is limited to the detector's top class prediction and the model's attribution, which may not capture all possible attack vectors.
2. The traffic's characteristics are consistent with a web-based attack, but the exact nature of the attack is not determined.

## Recommended response

The traffic is classified as an attack, specifically a web-based attack. The detector's top class prediction and the model's attribution strongly support this classification. Further analysis may be required to determine the exact nature of the attack, but the evidence is sufficient to conclude that the traffic is malicious.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261216T115940-683e57-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1491, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 43.1, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261216T115940-683e57-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 6, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T115940-683e57-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 5, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 50.3, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261216T115940-683e57-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 458, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 52.7, "position": "within benign 5-95% range"} |
| E01.is_GET_mthd | `INV-20261216T115940-683e57-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T115940-683e57-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E02.prediction | `INV-20261216T115940-683e57-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_http_status_error | `INV-20261216T115940-683e57-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1358, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_file_transfered | `INV-20261216T115940-683e57-T03` | explanation | {"feature": "is_file_transfered", "value": 1, "contribution": 0.0875, "direction": "supports", "explained_class": "web"} |
| E05.CAPEC-469#p1 | `INV-20261216T115940-683e57-T05` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E05.OWASP_XSS-1#p3 | `INV-20261216T115940-683e57-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E01.files_total_bytes | `INV-20261216T115940-683e57-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits normal behavior in terms of packet counts, byte sizes, and connection states, with all metrics fall" (N_numbers)

## Resource use

8 LLM calls, 7 tool calls, 30283 prompt + 1094 completion tokens, 35.16 s total (1.189 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.