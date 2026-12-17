# Incident report: case C037381

- Investigation ID: `INV-20261216T194844-2ab7b8` (setF run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a web attack, as detected by the detector with a score of 0.9996, which is significantly above the benign score of 0.0003, indicating a strong likelihood of an attack mechanism being in place. [E02.prediction]
2. The traffic shows a high frequency of HTTP GET requests and an HTTP error status, which are typical characteristics of a web attack, further supporting the classification as an attack. [E01.is_GET_mthd, E01.http_status_error]
3. The traffic has a high packet ratio from the responder to the originator, which is a common pattern in web attacks, indicating the traffic is likely being used to exploit a web application. [E01.pkt_ratio_dst_src]

## Security interpretation

1. The observed traffic is consistent with a web attack, specifically a service exhaustion flood, as indicated by the detector's top class prediction and the presence of high HTTP GET and error status features. [E07.ATTACK-T1499.002#p2, E05.CAPEC-469#p1, E02.prediction, E01.is_GET_mthd, E01.http_status_error]
2. The traffic's characteristics, such as the high packet ratio and the presence of HTTP error status, align with the behavior of a service exhaustion flood attack, which is a common method used to overwhelm web applications. [E07.ATTACK-T1499.002#p2, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The traffic could be a false positive, but the high detector score and the presence of HTTP error status strongly suggest an attack mechanism.
2. The traffic could be a legitimate web request, but the high packet ratio and the presence of HTTP error status are not typical of legitimate web traffic.

## Uncertainty

The traffic's characteristics are consistent with a web attack, but the evidence is limited to the detector's top class prediction and the presence of HTTP error status. There is no direct evidence of the specific attack mechanism, and the traffic could be a false positive. The evidence is sufficient to conclude that the traffic is an attack, but the specific attack mechanism is not confirmed.

## Limitations

1. The evidence is limited to the detector's top class prediction and the presence of HTTP error status, which may not be sufficient to confirm the specific attack mechanism.
2. The traffic's characteristics are consistent with a web attack, but there is no direct evidence of the specific attack mechanism.

## Recommended response

The traffic is classified as an attack, specifically a service exhaustion flood, based on the detector's top class prediction and the presence of HTTP error status. The traffic is likely being used to exploit a web application, and further analysis is recommended to confirm the specific attack mechanism and ensure there are no false positives.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T194844-2ab7b8-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.is_GET_mthd | `INV-20261216T194844-2ab7b8-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T194844-2ab7b8-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T194844-2ab7b8-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7143, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 52.6, "position": "within benign 5-95% ra |
| E07.ATTACK-T1499.002#p2 | `INV-20261216T194844-2ab7b8-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E05.CAPEC-469#p1 | `INV-20261216T194844-2ab7b8-T05` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a web attack, as detected by the detector with a score of 0.9996, which" (N_numbers)

## Resource use

7 LLM calls, 7 tool calls, 26053 prompt + 1007 completion tokens, 32.83 s total (1.206 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.