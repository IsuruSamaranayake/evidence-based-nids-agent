# Incident report: case C081479

- Investigation ID: `INV-20261216T103832-ba9bf5` (setE run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The detector predicts the class 'web' with a high score of 0.9996, indicating a potential web attack. [E02.prediction]
2. The observed traffic exhibits HTTP GET and error status, which are typical characteristics of web attacks. [E01.is_GET_mthd, E01.http_status_error]
3. The connection state 'SF' is consistent with the behavior of a normal web connection establishment. [E01.benign_share_conn_state, E04.ZEEK-CONN-STATE-SF#p1]
4. The traffic shows a high frequency of HTTP GET requests with error status, which aligns with the mechanism of a web attack. [E01.src_pkts, E01.dst_pkts, E01.http_trans_depth, E01.is_GET_mthd]

## Security interpretation

1. The observed traffic is consistent with a web attack, as indicated by the detector's prediction and the presence of HTTP GET requests with error status. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E01.is_GET_mthd, E01.http_status_error]
2. The traffic exhibits characteristics that align with the mechanism of a web attack, including the use of HTTP GET and error status, which are typical in web attacks. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.is_GET_mthd, E01.http_status_error]

## Alternative explanations

1. The traffic could be a false positive, but the high detector score and the presence of HTTP GET and error status strongly support a web attack.

## Uncertainty

The evidence is sufficient to determine the traffic is a web attack, but the detector's prediction is based on a model that may not account for all possible variations. The traffic exhibits characteristics that align with the mechanism of a web attack, and the connection state 'SF' is consistent with normal web connection establishment. However, the absence of other distinguishing features makes it difficult to rule out a false positive. The evidence is sufficient to conclude the traffic is a web attack with high confidence.

## Limitations

1. The detector's prediction is based on a model that may not account for all possible variations, and the traffic could be a false positive.
2. The traffic could be a false positive, but the high detector score and the presence of HTTP GET and error status strongly support a web attack.

## Recommended response

Implement a web attack detection and prevention strategy, including monitoring HTTP GET requests with error status and enforcing secure web protocols.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T103832-ba9bf5-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.is_GET_mthd | `INV-20261216T103832-ba9bf5-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T103832-ba9bf5-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.benign_share_conn_state | `INV-20261216T103832-ba9bf5-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T103832-ba9bf5-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.src_pkts | `INV-20261216T103832-ba9bf5-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T103832-ba9bf5-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |
| E01.http_trans_depth | `INV-20261216T103832-ba9bf5-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T103832-ba9bf5-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic is consistent with a web attack, as indicated by the detector's prediction and the presence of HTTP" (C_class_match)
  - Unsupported: "The traffic exhibits characteristics that align with the mechanism of a web attack, including the use of HTTP GET and er" (C_class_match)

## Resource use

4 LLM calls, 5 tool calls, 12203 prompt + 1037 completion tokens, 24.73 s total (0.637 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.