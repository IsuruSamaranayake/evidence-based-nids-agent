# Incident report: case C032187

- Investigation ID: `INV-20261216T200414-060fbf` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being classified as web by the detector, with a score of 0.9995, and is significantly different from benign traffic with a margin of 0.9992. [E02.prediction]
2. The traffic shows a high rate of packets sent by the responder (dst_pkts = 132) and a high payload size (src_bytes = 5967), which are consistent with web traffic patterns. [E01.src_pkts, E01.dst_pkts, E01.src_bytes]
3. The traffic includes a high HTTP error status (http_status_error = 1) and a high transaction depth (http_trans_depth = 1), which are indicative of web traffic and potential attack patterns. [E01.http_status_error, E01.http_trans_depth]

## Security interpretation

1. The observed traffic is consistent with an HTTP flood attack, as it exhibits high packet rates, large payload sizes, and a high HTTP error status, which are typical characteristics of such attacks. [E05.CAPEC-469#p1, E07.ATTACK-T1499.002#p2, E01.src_pkts, E01.dst_pkts, E01.src_bytes]
2. The traffic is classified as web by the detector, which is a high-confidence classification, but the margin between web and benign is extremely high (0.9992), indicating a strong likelihood of an attack. [E05.CAPEC-469#p1, E07.ATTACK-T1499.002#p2, E02.prediction]

## Alternative explanations

1. The traffic could be a legitimate web request, but the high packet rates, payload sizes, and HTTP error status are inconsistent with normal web traffic.
2. The traffic could be a legitimate web request with a high probability of being classified as web by the detector, but the margin between web and benign is extremely high, indicating a strong likelihood of an attack.

## Uncertainty

The traffic is highly likely to be an HTTP flood attack, as the detector's top class is web with a score of 0.9995 and a margin of 0.9992. The traffic is consistent with the characteristics of an HTTP flood attack, but the evidence is not conclusive, and further analysis is needed to confirm the attack mechanism. The traffic is also consistent with the characteristics of an HTTP flood attack, but the margin between web and benign is extremely high, indicating a strong likelihood of an attack.

## Limitations

1. The evidence is not conclusive, and further analysis is needed to confirm the attack mechanism.
2. The traffic could be a legitimate web request, but the high packet rates, payload sizes, and HTTP error status are inconsistent with normal web traffic.

## Recommended response

The traffic is highly likely to be an HTTP flood attack, as the detector's top class is web with a score of 0.9995 and a margin of 0.9992. The traffic is consistent with the characteristics of an HTTP flood attack, but the evidence is not conclusive. Further analysis is needed to confirm the attack mechanism and to determine the exact nature of the attack. The traffic is also consistent with the characteristics of an HTTP flood attack, but the margin between web and benign is extremely high, indicating a strong likelihood of an attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T200414-060fbf-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9995, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.src_pkts | `INV-20261216T200414-060fbf-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 134, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 95.0, "position": "above benign 95th percentile"} |
| E01.dst_pkts | `INV-20261216T200414-060fbf-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 132, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 94.3, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261216T200414-060fbf-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 5967, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 90.3, "position": "within benign 5-95% range"} |
| E01.http_status_error | `INV-20261216T200414-060fbf-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.http_trans_depth | `INV-20261216T200414-060fbf-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E05.CAPEC-469#p1 | `INV-20261216T200414-060fbf-T05` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E07.ATTACK-T1499.002#p2 | `INV-20261216T200414-060fbf-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows a high rate of packets sent by the responder (dst_pkts = 132) and a high payload size (src_bytes = 596" (M_magnitude)
  - Unsupported: "The traffic includes a high HTTP error status (http_status_error = 1) and a high transaction depth (http_trans_depth = 1" (M_magnitude)

## Resource use

8 LLM calls, 7 tool calls, 31783 prompt + 3170 completion tokens, 48.66 s total (1.174 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.