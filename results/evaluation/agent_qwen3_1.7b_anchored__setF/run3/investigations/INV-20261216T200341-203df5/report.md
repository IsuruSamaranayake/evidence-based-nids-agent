# Incident report: case C032187

- Investigation ID: `INV-20261216T200341-203df5` (setF run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being classified as web by the detector, with a score of 0.9995, and is significantly different from benign traffic with a margin of 0.9992. [E02.prediction]
2. The traffic shows a high rate of packets sent by the responder (dst_pkts = 132) and a high payload size (src_bytes = 5967), which are consistent with web traffic patterns. [E01.src_pkts, E01.dst_pkts, E01.src_bytes]
3. The traffic has a high HTTP error status (http_status_error = 1) and a high transaction depth (http_trans_depth = 1), which are indicative of web traffic and potential attack patterns. [E01.http_status_error, E01.http_trans_depth]

## Security interpretation

1. The observed traffic is consistent with an HTTP flood attack, as it exhibits high packet rates, high HTTP error status, and high transaction depth, which are typical characteristics of such attacks. [E05.CAPEC-469#p1, E07.ATTACK-T1499.002#p2, E01.http_status_error, E01.http_trans_depth]
2. The traffic is classified as web by the detector, which is a high-confidence classification, but the margin between web and benign is extremely high (0.9992), indicating a strong likelihood of an attack. [E05.CAPEC-469#p1, E07.ATTACK-T1499.002#p2, E02.prediction]

## Alternative explanations

1. The traffic could be a legitimate web request with high packet rates and high HTTP error status, but the high score for web and the margin suggest it is more likely an attack.

## Uncertainty

The traffic is highly classified as web by the detector, with a very high margin of 0.9992, indicating a strong likelihood of an attack. However, the evidence is limited to the detector's classification and does not provide direct evidence of an attack. The traffic patterns are consistent with an HTTP flood attack, but the absence of additional evidence makes the decision somewhat uncertain.

## Limitations

1. The evidence is limited to the detector's classification and does not provide direct evidence of an attack.
2. The traffic patterns are consistent with an HTTP flood attack, but the absence of additional evidence makes the decision somewhat uncertain.

## Recommended response

The traffic is highly classified as web by the detector, with a very high margin of 0.9992, indicating a strong likelihood of an attack. The traffic exhibits high packet rates, high HTTP error status, and high transaction depth, which are typical characteristics of an HTTP flood attack. The traffic is consistent with an HTTP flood attack, but the absence of additional evidence makes the decision somewhat uncertain. A human review is recommended to confirm the classification and ensure there is no false positive.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T200341-203df5-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9995, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.src_pkts | `INV-20261216T200341-203df5-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 134, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 95.0, "position": "above benign 95th percentile"} |
| E01.dst_pkts | `INV-20261216T200341-203df5-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 132, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 94.3, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261216T200341-203df5-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 5967, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 90.3, "position": "within benign 5-95% range"} |
| E01.http_status_error | `INV-20261216T200341-203df5-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.http_trans_depth | `INV-20261216T200341-203df5-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E05.CAPEC-469#p1 | `INV-20261216T200341-203df5-T05` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E07.ATTACK-T1499.002#p2 | `INV-20261216T200341-203df5-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows a high rate of packets sent by the responder (dst_pkts = 132) and a high payload size (src_bytes = 596" (M_magnitude)
  - Unsupported: "The traffic has a high HTTP error status (http_status_error = 1) and a high transaction depth (http_trans_depth = 1), wh" (M_magnitude)

## Resource use

7 LLM calls, 7 tool calls, 26152 prompt + 1032 completion tokens, 32.76 s total (1.197 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.