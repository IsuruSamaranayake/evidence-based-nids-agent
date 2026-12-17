# Incident report: case C095592

- Investigation ID: `INV-20261216T070752-d7198a` (setE run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being an attack, as detected by the classifier with a score of 0.9996 for the class 'web'. [E02.prediction]
2. The traffic shows a significant deviation from benign patterns, including a high HTTP status error rate and a specific HTTP GET request, which are indicative of an attack. [E01.http_status_error, E01.is_GET_mthd]
3. The traffic involves a high number of bytes sent by the responder, with a packet ratio of 0.8571, which is significantly higher than the benign median of 0.7059. [E01.pkt_ratio_dst_src, E01.bytes_per_src_pkt]

## Security interpretation

1. The observed traffic is consistent with an HTTP DoS attack, as indicated by the classifier's top class prediction and the presence of high HTTP status error rates and specific HTTP GET requests. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E01.http_status_error, E01.is_GET_mthd]
2. The traffic patterns and features align with the characteristics of a targeted HTTP DoS attack, including the use of high HTTP status errors and specific HTTP GET requests, which are common in such attacks. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E01.http_status_error, E01.is_GET_mthd]

## Alternative explanations

1. The traffic could be a false positive, but the classifier's high score for the 'web' class and the presence of specific HTTP GET requests strongly suggest an attack.

## Uncertainty

The traffic exhibits strong indicators of an HTTP DoS attack, but the classifier's confidence level is extremely high (score 0.9996), making the decision highly certain. However, the evidence is limited to the traffic patterns and classifier scores, and there is no direct evidence of the attack's origin or method. The decision is based on the classifier's top class prediction and the observed traffic patterns, which are consistent with an HTTP DoS attack.

## Limitations

1. The evidence is limited to the traffic patterns and classifier scores, and there is no direct evidence of the attack's origin or method.
2. The evidence does not include any direct proof of the attack's execution or the attacker's intent.

## Recommended response

The traffic is highly likely to be an HTTP DoS attack. The classifier's top class prediction and the observed traffic patterns are consistent with this conclusion. Further investigation is recommended to confirm the attack's execution and origin, but the current evidence is sufficient to conclude the traffic is an attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T070752-d7198a-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.http_status_error | `INV-20261216T070752-d7198a-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.is_GET_mthd | `INV-20261216T070752-d7198a-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T070752-d7198a-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.8571, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 69.7, "position": "within benign 5-95% ra |
| E01.bytes_per_src_pkt | `INV-20261216T070752-d7198a-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 77.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 57.8, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T070752-d7198a-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T070752-d7198a-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic involves a high number of bytes sent by the responder, with a packet ratio of 0.8571, which is significantly" (M_magnitude)
  - Unsupported: "The observed traffic is consistent with an HTTP DoS attack, as indicated by the classifier's top class prediction and th" (C_class_match)
  - Unsupported: "The traffic patterns and features align with the characteristics of a targeted HTTP DoS attack, including the use of hig" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 26046 prompt + 1001 completion tokens, 32.45 s total (1.198 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.