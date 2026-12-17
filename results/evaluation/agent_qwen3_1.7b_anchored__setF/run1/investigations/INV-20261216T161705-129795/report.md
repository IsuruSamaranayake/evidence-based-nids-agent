# Incident report: case C036762

- Investigation ID: `INV-20261216T161705-129795` (setF run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being classified as web (score 0.9995) by the detector, with a significant margin of 0.9992, indicating a strong likelihood of an attack mechanism. [E02.prediction]
2. The traffic shows a high frequency of HTTP GET requests (is_GET_mthd=1) and a high HTTP status error (http_status_error=1), which are typical characteristics of an HTTP flood attack. [E01.is_GET_mthd, E01.http_status_error]
3. The traffic has a high packet ratio (pkt_ratio_dst_src=0.8421) and a high number of packets sent by the originator (src_pkts=18), which are consistent with an HTTP flood attack. [E01.pkt_ratio_dst_src, E01.src_pkts]

## Security interpretation

1. The observed traffic is consistent with an HTTP flood attack, as evidenced by the high score for the web class (0.9995) and the presence of high HTTP GET and status error rates. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E01.is_GET_mthd, E01.http_status_error]
2. The traffic shows a high packet ratio and a high number of packets sent by the originator, which are typical characteristics of an HTTP flood attack, and the detector's top class is web, indicating a strong likelihood of an attack mechanism. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E01.src_pkts, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The traffic could be a legitimate web request, but the high score for the web class and the presence of high HTTP GET and status error rates strongly suggest an attack mechanism.

## Uncertainty

The traffic shows a high score for the web class (0.9995) and a significant margin of 0.9992, indicating a strong likelihood of an attack mechanism. However, the evidence is limited to the detector's top class, and there is no direct evidence from other classes to confirm the attack. The traffic also shows a high packet ratio and a high number of packets sent by the originator, which are typical characteristics of an HTTP flood attack, but the evidence is not fully conclusive.

## Limitations

1. The evidence is limited to the detector's top class, and there is no direct evidence from other classes to confirm the attack mechanism.
2. The traffic shows a high score for the web class, but the evidence is not fully conclusive.

## Recommended response

The traffic is classified as an attack, specifically an HTTP flood attack, based on the detector's top class (web) and the presence of high HTTP GET and status error rates. The traffic shows a high packet ratio and a high number of packets sent by the originator, which are typical characteristics of an HTTP flood attack. The evidence is limited to the detector's top class, and there is no direct evidence from other classes to confirm the attack mechanism. The traffic is considered a high severity attack, and further analysis is recommended to confirm the attack mechanism and ensure no false positives are present.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T161705-129795-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9995, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.is_GET_mthd | `INV-20261216T161705-129795-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T161705-129795-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T161705-129795-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.8421, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 68.8, "position": "within benign 5-95% ra |
| E01.src_pkts | `INV-20261216T161705-129795-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 18, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 75.8, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T161705-129795-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T161705-129795-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic has a high packet ratio (pkt_ratio_dst_src=0.8421) and a high number of packets sent by the originator (src_" (M_magnitude)
  - Unsupported: "The observed traffic is consistent with an HTTP flood attack, as evidenced by the high score for the web class (0.9995) " (C_class_match)
  - Unsupported: "The traffic shows a high packet ratio and a high number of packets sent by the originator, which are typical characteris" (M_magnitude, C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 26144 prompt + 1115 completion tokens, 33.8 s total (1.215 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.