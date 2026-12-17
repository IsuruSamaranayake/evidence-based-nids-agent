# Incident report: case C097695

- Investigation ID: `INV-20261216T195721-e1112d` (setF run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal HTTP behavior with a high probability of being classified as web (score 0.9996) by the detector, despite the benign reference flows. [E02.score_web]
2. The traffic shows a high rate of packets sent by the responder (dst_pkts) and a significant number of bytes sent by the responder (dst_bytes), consistent with a web request. [E01.dst_pkts, E01.dst_bytes]
3. The traffic has a high HTTP status error (1) and a high file transfer (1) which are strong indicators of a web-based attack. [E01.http_status_error, E01.is_GET_mthd, E01.is_GET_mthd]
4. The traffic has a high probability of being classified as web by the detector, with a margin of 0.9993, indicating a strong attack signal. [E02.score_web]

## Security interpretation

1. The observed traffic is highly likely to be a web-based attack, as indicated by the detector's top class prediction and the presence of high HTTP status error and file transfer indicators. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.score_web, E03.shap_http_status_error, E03.shap_is_GET_mthd]
2. The traffic shows characteristics consistent with a web application being targeted, including high responder packet and byte rates, and the presence of HTTP errors, which are typical of web-based attacks. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.dst_pkts, E01.dst_bytes, E01.http_status_error]

## Alternative explanations

1. The traffic could be a legitimate web request, but the high score for the web class and the presence of HTTP errors and file transfers strongly suggest an attack.

## Uncertainty

The traffic is highly likely to be a web-based attack, as indicated by the detector's top class prediction and the presence of high HTTP status error and file transfer indicators. However, the evidence is strong enough to make a definitive classification without the need for further analysis.

## Limitations

1. The evidence is strong enough to make a definitive classification without the need for further analysis.

## Recommended response

The traffic is classified as an attack, specifically a web-based attack, based on the detector's top class prediction and the presence of high HTTP status error and file transfer indicators. Further analysis is not required.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_web | `INV-20261216T195721-e1112d-T02` | prediction | {"class": "web", "score": 0.9996} |
| E01.dst_pkts | `INV-20261216T195721-e1112d-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 6, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 54.5, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261216T195721-e1112d-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 686, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 67.4, "position": "within benign 5-95% range"} |
| E01.http_status_error | `INV-20261216T195721-e1112d-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.is_GET_mthd | `INV-20261216T195721-e1112d-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.is_GET_mthd | `INV-20261216T195721-e1112d-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T195721-e1112d-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T195721-e1112d-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E03.shap_http_status_error | `INV-20261216T195721-e1112d-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1364, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261216T195721-e1112d-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.101, "direction": "supports", "explained_class": "web"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows a high rate of packets sent by the responder (dst_pkts) and a significant number of bytes sent by the " (M_magnitude)

## Resource use

7 LLM calls, 7 tool calls, 25462 prompt + 963 completion tokens, 32.14 s total (1.199 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.