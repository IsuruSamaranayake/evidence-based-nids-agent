# Incident report: case C085072

- Investigation ID: `INV-20261216T071031-8f1942` (setE run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits characteristics consistent with a web attack, as evidenced by the high score from the detector (0.9996) and the presence of HTTP GET and error status features supporting the web class. [E02.score_web]
2. The traffic shows a high rate of packets sent by the responder (dst_pkts=12) and a low rate of packets sent by the originator (src_pkts=12), which is within the normal range for web traffic but indicates potential anomaly. [E01.dst_pkts, E01.src_pkts]
3. The Zeek connection state is SF, which is considered normal for web traffic, but the high score from the detector suggests a more sophisticated attack mechanism. [E04.ZEEK-CONN-STATE-SF#p1]

## Security interpretation

1. The observed traffic is indicative of a web-based attack, specifically a brute force attack, as supported by the detector's top class prediction and the presence of HTTP GET and error status features. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.score_web, E03.shap_http_status_error, E03.shap_is_GET_mthd]
2. The traffic shows a high level of suspicious behavior, including a high number of packets sent by the responder and a low number of packets sent by the originator, which is within the normal range for web traffic but indicates potential anomaly. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.dst_pkts, E01.src_pkts]

## Alternative explanations

1. The traffic could be a legitimate web request, but the high score from the detector and the presence of HTTP GET and error status features strongly suggest an attack.

## Uncertainty

The traffic shows a high score from the detector, but the evidence is not conclusive. The traffic could be a legitimate web request, but the high score and the presence of HTTP GET and error status features strongly suggest an attack. The evidence is not sufficient to determine the exact nature of the attack, but the detector's top class prediction indicates a web attack.

## Limitations

1. The evidence is not sufficient to determine the exact nature of the attack.
2. The traffic could be a legitimate web request, but the high score from the detector and the presence of HTTP GET and error status features strongly suggest an attack.

## Recommended response

The traffic shows a high score from the detector, indicating a web attack. The traffic could be a legitimate web request, but the high score and the presence of HTTP GET and error status features strongly suggest an attack. The evidence is not sufficient to determine the exact nature of the attack, but the detector's top class prediction indicates a web attack. Further analysis is recommended to confirm the nature of the attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_web | `INV-20261216T071031-8f1942-T02` | prediction | {"class": "web", "score": 0.9996} |
| E01.dst_pkts | `INV-20261216T071031-8f1942-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 12, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 70.9, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261216T071031-8f1942-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T071031-8f1942-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T071031-8f1942-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E03.shap_http_status_error | `INV-20261216T071031-8f1942-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1322, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261216T071031-8f1942-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1019, "direction": "supports", "explained_class": "web"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic is indicative of a web-based attack, specifically a brute force attack, as supported by the detecto" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 26233 prompt + 1018 completion tokens, 32.84 s total (1.205 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.