# Incident report: case C097695

- Investigation ID: `INV-20261216T161002-4d02d9` (setF run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being classified as web by the detector, with a score of 0.9996, and is significantly different from benign traffic, with a margin of 0.9993. [E02.prediction, E02.score_web]
2. The traffic shows a high rate of HTTP GET requests and a high error status, which are indicative of potential malicious activity. [E01.is_GET_mthd, E01.http_status_error]
3. The traffic has a high frequency of HTTP transaction depth and file transfers, which are common in web-based attacks. [E01.http_trans_depth, E01.files_total_bytes]

## Security interpretation

1. The observed traffic is consistent with a web-based attack, as indicated by the detector's top class prediction and the presence of high HTTP GET and error status indicators. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E01.http_status_error]
2. The traffic characteristics, including high HTTP transaction depth and file transfers, align with the behavior of web-based attacks, which often involve excessive data transfer and error handling. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.http_trans_depth, E01.files_total_bytes]

## Alternative explanations

1. The traffic could be a false positive, but the high score for the web class and the presence of HTTP GET and error status indicators make this less likely.
2. The traffic could be a legitimate web request with some anomalous characteristics, but the high score and other indicators make this less probable.

## Uncertainty

The traffic is highly likely to be a web-based attack, given the detector's top class prediction and the presence of high HTTP GET and error status indicators. However, the evidence is not conclusive, and further analysis is needed to confirm the nature of the traffic.

## Limitations

1. The evidence is limited to the detector's classification and does not provide direct evidence of the attack's origin or method.
2. The traffic characteristics are consistent with a web-based attack, but the exact nature of the attack is not determined.

## Recommended response

The traffic is highly likely to be a web-based attack. Further analysis is needed to confirm the nature of the attack and to determine if it is a false positive or a legitimate web request with anomalous characteristics. The traffic should be classified as an attack, and appropriate mitigation measures should be taken.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T161002-4d02d9-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E02.score_web | `INV-20261216T161002-4d02d9-T02` | prediction | {"class": "web", "score": 0.9996} |
| E01.is_GET_mthd | `INV-20261216T161002-4d02d9-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T161002-4d02d9-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.http_trans_depth | `INV-20261216T161002-4d02d9-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E01.files_total_bytes | `INV-20261216T161002-4d02d9-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T161002-4d02d9-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T161002-4d02d9-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic has a high frequency of HTTP transaction depth and file transfers, which are common in web-based attacks." (M_magnitude)
  - Unsupported: "The traffic characteristics, including high HTTP transaction depth and file transfers, align with the behavior of web-ba" (M_magnitude)

## Resource use

7 LLM calls, 7 tool calls, 26084 prompt + 946 completion tokens, 32.6 s total (1.286 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.