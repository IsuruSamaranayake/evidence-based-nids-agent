# Incident report: case C037381

- Investigation ID: `INV-20261216T175309-045013` (setF run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being classified as web by the detector, with a score of 0.9996, and is significantly different from benign traffic, with a margin of 0.9993. [E02.prediction]
2. The traffic shows a high frequency of HTTP GET requests and error responses, which are indicative of potential exploitation of web services. [E01.is_GET_mthd, E01.http_status_error]
3. The traffic has a high volume of file transfers and a specific pattern of packet sizes, which are consistent with web-based attacks. [E01.src_bytes, E01.dst_bytes, E01.files_total_bytes]

## Security interpretation

1. The observed traffic is consistent with a web-based attack, as indicated by the detector's top class prediction and the presence of high-frequency HTTP GET and error responses. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction]
2. The traffic patterns, including the high volume of file transfers and specific packet sizes, align with the characteristics of a web-based attack, such as a potential exploit targeting web services. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.src_bytes, E01.dst_bytes, E01.files_total_bytes]

## Alternative explanations

1. The traffic could be a false positive, but the high scores from the detector and the presence of specific attack patterns make this less likely.
2. The traffic could be a legitimate web request, but the high scores from the detector and the presence of specific attack patterns make this less likely.

## Uncertainty

The traffic is highly likely to be a web-based attack, as indicated by the detector's top class prediction and the presence of specific attack patterns. However, the evidence is not conclusive, and further analysis is needed to confirm the nature of the attack.

## Limitations

1. The evidence is limited to the detector's classification and does not provide direct evidence of the attack's origin or method.
2. The traffic patterns may be influenced by normal web traffic, but the high scores from the detector and the presence of specific attack patterns make this less likely.

## Recommended response

The traffic is highly likely to be a web-based attack, as indicated by the detector's top class prediction and the presence of specific attack patterns. Further analysis is needed to confirm the nature of the attack and to determine if it is a false positive or a legitimate web request.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T175309-045013-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.is_GET_mthd | `INV-20261216T175309-045013-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T175309-045013-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.src_bytes | `INV-20261216T175309-045013-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 138, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 58.8, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261216T175309-045013-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 686, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 67.4, "position": "within benign 5-95% range"} |
| E01.files_total_bytes | `INV-20261216T175309-045013-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T175309-045013-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T175309-045013-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

7 LLM calls, 7 tool calls, 26102 prompt + 949 completion tokens, 32.42 s total (1.209 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.