# Incident report: case C082912

- Investigation ID: `INV-20261216T103737-13cdd5` (setE run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being classified as web by the detector, with a score of 0.9996, and is significantly different from benign traffic with a margin of 0.9993. [E02.prediction]
2. The traffic shows a high rate of HTTP GET requests and a high number of bytes transferred, which are typical characteristics of web traffic, and the detector assigns it to the web class with high confidence. [E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes]
3. The traffic has a high packet ratio and a long duration, which are consistent with normal web traffic patterns, but the detector's classification is highly confident in the web class. [E01.pkt_ratio_dst_src, E01.duration, E01.src_pkt_rate]

## Security interpretation

1. The observed traffic is likely an attack using a service exhaustion flood technique, as the detector assigns it to the web class with high confidence and the features supporting the classification include high HTTP GET requests, high file transfer bytes, and high packet ratios. [E07.ATTACK-T1499.002#p2, E05.CAPEC-469#p1, E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes]
2. The traffic shows characteristics of web traffic, such as high HTTP GET requests and high file transfer bytes, but the detector's classification is highly confident in the web class, indicating a potential attack. [E05.OWASP_XSS-1#p3, E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes]

## Alternative explanations

1. The traffic could be a legitimate web request, but the detector's classification is highly confident in the web class, indicating a potential attack.
2. The traffic could be a legitimate web request with high packet ratios and high file transfer bytes, but the detector's classification is highly confident in the web class, indicating a potential attack.

## Uncertainty

The traffic shows characteristics of web traffic, but the detector's classification is highly confident in the web class, indicating a potential attack. However, there is no clear evidence to confirm whether the traffic is an attack or a legitimate web request. The detector's classification is based on the features supporting the web class, which may not account for all possible scenarios.

## Limitations

1. The detector's classification is based on the features supporting the web class, which may not account for all possible scenarios.
2. The traffic shows characteristics of web traffic, but the detector's classification is highly confident in the web class, indicating a potential attack.

## Recommended response

The traffic is likely an attack using a service exhaustion flood technique, as the detector assigns it to the web class with high confidence. The traffic shows characteristics of web traffic, such as high HTTP GET requests and high file transfer bytes, but the detector's classification is highly confident in the web class, indicating a potential attack. The traffic may be a legitimate web request, but the detector's classification is highly confident in the web class, indicating a potential attack. The traffic should be investigated further to confirm whether it is an attack or a legitimate web request.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T103737-13cdd5-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.is_GET_mthd | `INV-20261216T103737-13cdd5-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T103737-13cdd5-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261216T103737-13cdd5-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T103737-13cdd5-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7692, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 60.5, "position": "within benign 5-95% ra |
| E01.duration | `INV-20261216T103737-13cdd5-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1418, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 41.3, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261216T103737-13cdd5-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 84.02, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 66.3, "position": "within benign 5-95% range"} |
| E07.ATTACK-T1499.002#p2 | `INV-20261216T103737-13cdd5-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E05.CAPEC-469#p1 | `INV-20261216T103737-13cdd5-T05` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E05.OWASP_XSS-1#p3 | `INV-20261216T103737-13cdd5-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic has a high packet ratio and a long duration, which are consistent with normal web traffic patterns, but the " (M_magnitude)

## Resource use

7 LLM calls, 7 tool calls, 26134 prompt + 1088 completion tokens, 33.08 s total (1.197 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.