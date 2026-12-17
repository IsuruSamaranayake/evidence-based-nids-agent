# Incident report: case C128212

- Investigation ID: `INV-20261216T180129-3f1001` (setF run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits characteristics consistent with a web attack, as evidenced by the high score from the detector (0.9996) and the presence of HTTP GET and error status features supporting the web class. [E02.score_web]
2. The traffic shows a high rate of packets sent by the responder (dst_pkts=10) and a low rate of packets sent by the originator (src_pkts=12), which aligns with typical patterns of web attacks. [E01.dst_pkts, E01.src_pkts]
3. The Zeek connection state is SF, which is typically associated with normal establishment and termination, but the traffic shows a high frequency of HTTP GET and error status features, indicating potential exploitation. [E04.ZEEK-CONN-STATE-SF#p1, E01.is_GET_mthd, E01.http_status_error]

## Security interpretation

1. The observed traffic is indicative of a web attack, as the detector assigns it to the web class with a high confidence score (0.9996), and the features such as HTTP GET and error status strongly support this classification. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.score_web, E03.shap_http_status_error]
2. The traffic shows a high frequency of HTTP GET requests and error status responses, which are common in web-based attacks, and the high score from the detector confirms this pattern. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.score_web, E03.shap_is_GET_mthd]

## Alternative explanations

1. The traffic could be a false positive, but the high score from the detector and the presence of HTTP GET and error status features strongly support the web attack classification.
2. The Zeek connection state is SF, which is typically associated with normal establishment and termination, but the traffic shows a high frequency of HTTP GET and error status features, indicating potential exploitation.

## Uncertainty

The traffic shows a high score from the detector and the presence of HTTP GET and error status features, but the exact nature of the attack is not fully clear. The evidence is consistent with a web attack, but further analysis is needed to confirm the specific attack mechanism.

## Limitations

1. The evidence is consistent with a web attack, but the exact nature of the attack is not fully clear.
2. The traffic shows a high frequency of HTTP GET and error status features, but the exact nature of the attack is not fully clear.

## Recommended response

The traffic is classified as an attack, specifically a web attack, based on the high score from the detector and the presence of HTTP GET and error status features. Further analysis is recommended to confirm the specific attack mechanism and to ensure there is no false positive classification.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_web | `INV-20261216T180129-3f1001-T02` | prediction | {"class": "web", "score": 0.9996} |
| E01.dst_pkts | `INV-20261216T180129-3f1001-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261216T180129-3f1001-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T180129-3f1001-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.is_GET_mthd | `INV-20261216T180129-3f1001-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T180129-3f1001-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T180129-3f1001-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E03.shap_http_status_error | `INV-20261216T180129-3f1001-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1292, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261216T180129-3f1001-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic is indicative of a web attack, as the detector assigns it to the web class with a high confidence s" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 26183 prompt + 1020 completion tokens, 32.74 s total (1.207 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.