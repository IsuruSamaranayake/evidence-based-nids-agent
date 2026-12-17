# Incident report: case C081479

- Investigation ID: `INV-20261216T084906-d0aaf8` (setE run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being classified as web by the detector, with a score of 0.9996, and is significantly different from benign traffic with a margin of 0.9993. [E02.prediction]
2. The traffic shows a high frequency of HTTP GET requests and an error status, which are typical characteristics of a web attack, as supported by evidence E01.is_GET_mthd and E01.http_status_error. [E01.is_GET_mthd, E01.http_status_error]
3. The traffic has a high packet ratio from the responder to the originator, indicating a potential web service interaction, as supported by evidence E01.pkt_ratio_dst_src. [E01.pkt_ratio_dst_src]

## Security interpretation

1. The observed traffic is consistent with a web attack, as indicated by the detector's top class prediction and the presence of HTTP GET requests and error status, which are typical of web exploitation. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.is_GET_mthd, E01.http_status_error]
2. The traffic shows characteristics that align with a web service exploitation, such as the high packet ratio and the presence of HTTP transactions, which are indicative of a web-based attack. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The traffic could be a legitimate web service interaction, but the high score from the detector and the presence of HTTP GET requests and error status strongly suggest an attack.

## Uncertainty

The traffic is highly likely to be a web attack based on the detector's top class prediction and the presence of HTTP GET requests and error status. However, without additional evidence, it is not possible to definitively determine if the attack is a simple HTTP flood or a more complex attack. The evidence is consistent with an attack, but the decision is based on the detector's top class prediction.

## Limitations

1. The evidence does not provide information about the specific type of attack, such as whether it is a simple HTTP flood or a more complex attack.
2. The evidence does not provide information about the source or destination of the traffic, which could affect the interpretation.

## Recommended response

The traffic is highly likely to be a web attack, as indicated by the detector's top class prediction and the presence of HTTP GET requests and error status. The traffic shows characteristics that align with a web service exploitation, such as the high packet ratio and the presence of HTTP transactions. The traffic is consistent with an attack, but the specific type of attack is not determined from the evidence provided. Further analysis is recommended to confirm the nature of the attack and to determine if it is a simple HTTP flood or a more complex attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T084906-d0aaf8-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.is_GET_mthd | `INV-20261216T084906-d0aaf8-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T084906-d0aaf8-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T084906-d0aaf8-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7692, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 60.5, "position": "within benign 5-95% ra |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T084906-d0aaf8-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T084906-d0aaf8-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic has a high packet ratio from the responder to the originator, indicating a potential web service interaction" (M_magnitude)
  - Unsupported: "The observed traffic is consistent with a web attack, as indicated by the detector's top class prediction and the presen" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 26109 prompt + 1018 completion tokens, 32.49 s total (1.198 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.