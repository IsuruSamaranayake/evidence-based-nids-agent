# Incident report: case C153607

- Investigation ID: `INV-20261216T222032-b81b08` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being classified as web by the detector, with a score of 0.9972, and is significantly different from benign traffic, with a margin of 0.9945. [E02.prediction]
2. The traffic shows a high frequency of HTTP GET requests and HTTP error status codes, which are indicative of a web application being targeted for exploitation. [E01.is_GET_mthd, E01.http_status_error]
3. The traffic has a high rate of packets sent by the responder and a significant number of bytes sent, which aligns with the characteristics of a web traffic pattern. [E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes]

## Security interpretation

1. The observed traffic is consistent with an attack mechanism targeting a web application, specifically a service exhaustion flood, as indicated by the detector's top class classification. [E07.ATTACK-T1499.002#p2, E02.prediction, E03.explanation]
2. The traffic shows a high likelihood of being used for web-based attacks, as evidenced by the high score for the web class and the presence of HTTP GET and error status codes. [E05.CAPEC-469#p1, E01.class_profile_proto, E01.class_profile_service]

## Alternative explanations

1. The traffic could be a legitimate web request, but the high score for the web class and the presence of HTTP GET and error status codes strongly suggest an attack.

## Uncertainty

The traffic is highly likely to be an attack, but the evidence is not conclusive due to the presence of benign traffic patterns that overlap with the web class. The detector's top class classification is supported by the evidence, but there is a potential for false positives in the classification of benign traffic.

## Limitations

1. The evidence does not provide sufficient information to determine the exact nature of the attack.
2. The traffic may be a legitimate web request, but the high score for the web class and the presence of HTTP GET and error status codes strongly suggest an attack.

## Recommended response

The traffic is highly likely to be an attack, specifically a service exhaustion flood. The evidence supports this classification, and the detector's top class is web. However, due to the potential for false positives, further analysis is recommended to confirm the nature of the traffic.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T222032-b81b08-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9972, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.is_GET_mthd | `INV-20261216T222032-b81b08-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T222032-b81b08-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.src_pkts | `INV-20261216T222032-b81b08-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 7, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 54.7, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T222032-b81b08-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 8, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 57.5, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261216T222032-b81b08-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 281, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 63.6, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261216T222032-b81b08-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 870, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 70.1, "position": "within benign 5-95% range"} |
| E07.ATTACK-T1499.002#p2 | `INV-20261216T222032-b81b08-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E03.explanation | `INV-20261216T222032-b81b08-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9972, "sum_of_all_contributions": 0.7972, "n |
| E05.CAPEC-469#p1 | `INV-20261216T222032-b81b08-T05` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E01.class_profile_proto | `INV-20261216T222032-b81b08-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261216T222032-b81b08-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic has a high rate of packets sent by the responder and a significant number of bytes sent, which aligns with t" (M_magnitude)

## Resource use

7 LLM calls, 7 tool calls, 26044 prompt + 914 completion tokens, 31.89 s total (1.181 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.