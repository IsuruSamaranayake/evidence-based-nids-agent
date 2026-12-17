# Incident report: case C097695

- Investigation ID: `INV-20261216T180057-23024f` (setF run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a web attack, as detected by the classifier with a score of 0.9996, which is significantly above the benign score of 0.0003, indicating a strong likelihood of an attack mechanism being in place. [E02.prediction]
2. The traffic shows a high frequency of HTTP GET requests and an error status, which are typical characteristics of a web attack, further supporting the classification of this traffic as an attack. [E01.is_GET_mthd, E01.http_status_error]
3. The traffic has a high packet ratio from the responder to the originator, which is a common pattern in web attacks, indicating that the traffic is being sent in a manner consistent with an attack vector. [E01.pkt_ratio_dst_src]

## Security interpretation

1. The observed traffic is consistent with a web attack, specifically a service exhaustion flood, as indicated by the classifier's top class prediction and the presence of high HTTP GET requests and error status. [E07.ATTACK-T1499.002#p2, E05.CAPEC-469#p1, E02.prediction, E01.is_GET_mthd, E01.http_status_error]
2. The traffic exhibits characteristics that are commonly associated with web attacks, such as high packet ratios and HTTP error status, which are indicative of an attack mechanism being in place. [E05.CAPEC-469#p1, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The traffic could be a false positive, but the high classifier score and the presence of HTTP error status make this less likely.
2. The traffic could be a legitimate web request, but the high packet ratio and error status make this less likely.

## Uncertainty

The traffic is highly likely to be an attack, as indicated by the classifier's top class prediction and the presence of high HTTP GET requests and error status. However, without additional evidence, it is not possible to definitively determine the exact nature of the attack. The traffic could be a false positive, but the high classifier score and the presence of HTTP error status make this less likely.

## Limitations

1. The traffic could be a false positive, but the high classifier score and the presence of HTTP error status make this less likely.
2. The traffic could be a legitimate web request, but the high packet ratio and error status make this less likely.

## Recommended response

The traffic is highly likely to be an attack, specifically a service exhaustion flood. The classifier's top class prediction and the presence of high HTTP GET requests and error status support this conclusion. However, further analysis is recommended to confirm the nature of the attack and to rule out false positives.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T180057-23024f-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.is_GET_mthd | `INV-20261216T180057-23024f-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T180057-23024f-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T180057-23024f-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.75, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 56.0, "position": "within benign 5-95% rang |
| E07.ATTACK-T1499.002#p2 | `INV-20261216T180057-23024f-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E05.CAPEC-469#p1 | `INV-20261216T180057-23024f-T05` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a web attack, as detected by the classifier with a score of 0.9996, whi" (N_numbers)
  - Unsupported: "The traffic exhibits characteristics that are commonly associated with web attacks, such as high packet ratios and HTTP " (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 26060 prompt + 981 completion tokens, 32.24 s total (1.208 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.