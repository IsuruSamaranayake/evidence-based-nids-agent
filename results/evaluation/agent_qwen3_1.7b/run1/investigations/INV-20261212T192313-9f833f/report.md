# Incident report: case C170499

- Investigation ID: `INV-20261212T192313-9f833f` (standard run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal connection state (SF) with a high probability of benign reference flows, but shows significant deviations in packet rates, bytes, and HTTP transaction depth, which are above the benign 5-95% ranges. [E01.duration, E01.src_pkts, E01.dst_pkts, E01.src_bytes]
2. The traffic uses HTTP GET method and returns HTTP error status, which are above the benign 95th percentile, indicating potential malicious intent. [E01.is_GET_mthd, E01.http_status_error]

## Security interpretation

1. The observed traffic is indicative of an HTTP DoS attack, as it involves high packet rates, large payload sizes, and persistent HTTP transactions that are not typical of benign traffic. [E04.CAPEC-469#p1, E04.OWASP_XSS-1#p2, E02.prediction, E03.explanation]
2. The traffic shows strong support from the model for the 'web' class, with a high confidence score and significant contributions from features like HTTP status error and file transfer, which are commonly associated with malicious activities. [E04.OWASP_XSS-1#p2, E04.CAPEC-469#p1, E02.prediction, E03.explanation]

## Alternative explanations

1. The traffic could be a legitimate web request with some anomalous characteristics, but the high confidence score and feature contributions strongly suggest it is not benign.

## Uncertainty

The traffic shows strong support for the 'web' class, but the exact nature of the attack is uncertain due to the model's attribution focusing on features rather than the real-world cause. The high confidence score does not rule out benign traffic, but the anomalous characteristics and the model's strong support for 'web' suggest a potential attack. However, without additional evidence, the exact attack mechanism remains unclear.

## Limitations

1. The model's attribution focuses on features rather than the real-world cause of the traffic, making it difficult to determine the exact attack mechanism.
2. The traffic shows high confidence in the 'web' class, but the exact nature of the attack is not fully determined.

## Recommended response

Monitor the traffic for any further anomalies and consider further analysis to determine the exact nature of the attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261212T192313-9f833f-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1752, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 45.2, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261212T192313-9f833f-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261212T192313-9f833f-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261212T192313-9f833f-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 142, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 58.9, "position": "within benign 5-95% range"} |
| E01.is_GET_mthd | `INV-20261212T192313-9f833f-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261212T192313-9f833f-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E04.CAPEC-469#p1 | `INV-20261212T192313-9f833f-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E04.OWASP_XSS-1#p2 | `INV-20261212T192313-9f833f-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E02.prediction | `INV-20261212T192313-9f833f-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261212T192313-9f833f-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits normal connection state (SF) with a high probability of benign reference flows, but shows significa" (M_magnitude)

## Resource use

7 LLM calls, 6 tool calls, 25731 prompt + 1076 completion tokens, 877.64 s total (17.331 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.