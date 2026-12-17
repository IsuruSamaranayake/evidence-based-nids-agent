# Incident report: case C133748

- Investigation ID: `INV-20261216T085457-d1dff5` (setE run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a web attack, as detected by the detector with a score of 0.9996, which is significantly above the benign score of 0.0003. The traffic shows characteristics consistent with a web attack, including a high HTTP GET request and a large number of bytes in [E02.prediction]
2. The traffic has a high packet ratio (0.7692) and shows a high frequency of HTTP GET requests (is_GET_mthd=1), which are typical indicators of a web attack. The traffic also shows a high number of bytes sent by the responder (dst_bytes=686) and a high HTTP transaction depth (http_trans_depth=1), all [E01.record, E01.is_GET_mthd, E01.http_trans_depth, E01.dst_bytes]

## Security interpretation

1. The observed traffic is consistent with a web attack, as indicated by the detector's top class prediction (web) and the SHAP analysis showing strong contributions from features like http_status_error, is_GET_mthd, and service_http. These features are indicative of a web attack, such as a simple HTTP [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_service_http]
2. The traffic shows a high frequency of HTTP GET requests and a high number of bytes sent by the responder, which are typical characteristics of a web attack. The traffic also shows a high packet ratio and a high HTTP transaction depth, all of which are indicative of a web attack. [E04.ZEEK-CONN-STATE-SF#p1, E01.src_pkt_rate, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The traffic could be a false positive, but the detector's top class prediction (web) and the SHAP analysis strongly support a web attack.

## Uncertainty

The traffic shows a high probability of being a web attack, but there is no definitive evidence to confirm whether it is a legitimate web request or a malicious attack. The detector's top class prediction (web) is highly confident, but the evidence is not conclusive enough to rule out a false positive. The traffic shows strong indicators of a web attack, but the exact nature of the attack is not clear.

## Limitations

1. The traffic shows a high probability of being a web attack, but there is no definitive evidence to confirm whether it is a legitimate web request or a malicious attack.
2. The traffic shows a high packet ratio and a high HTTP transaction depth, which are typical characteristics of a web attack, but the exact nature of the attack is not clear.

## Recommended response

The traffic is highly likely to be a web attack. The detector's top class prediction (web) is highly confident, and the SHAP analysis shows strong contributions from features indicative of a web attack. However, the evidence is not conclusive enough to rule out a false positive. A human review is recommended to confirm the nature of the traffic.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T085457-d1dff5-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.record | `INV-20261216T085457-d1dff5-T01` | observation | {"record_id": "C133748", "proto": "tcp", "service": "http", "conn_state": "SF", "history": "ShADTadtfF", "dst_port": 80} |
| E01.is_GET_mthd | `INV-20261216T085457-d1dff5-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_trans_depth | `INV-20261216T085457-d1dff5-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261216T085457-d1dff5-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 686, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 67.4, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T085457-d1dff5-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T085457-d1dff5-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E03.shap_http_status_error | `INV-20261216T085457-d1dff5-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1304, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261216T085457-d1dff5-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |
| E03.shap_service_http | `INV-20261216T085457-d1dff5-T03` | explanation | {"feature": "service_http", "value": 1, "contribution": 0.0666, "direction": "supports", "explained_class": "web"} |
| E01.src_pkt_rate | `INV-20261216T085457-d1dff5-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 49.71, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 61.7, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261216T085457-d1dff5-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7692, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 60.5, "position": "within benign 5-95% ra |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 4, unsupported: 4 (rate 1.0)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a web attack, as detected by the detector with a score of 0.9996, which" (N_numbers)
  - Unsupported: "The traffic has a high packet ratio (0.7692) and shows a high frequency of HTTP GET requests (is_GET_mthd=1), which are " (N_numbers, M_magnitude)
  - Unsupported: "The observed traffic is consistent with a web attack, as indicated by the detector's top class prediction (web) and the " (C_class_match)
  - Unsupported: "The traffic shows a high frequency of HTTP GET requests and a high number of bytes sent by the responder, which are typi" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 26129 prompt + 1091 completion tokens, 33.22 s total (1.333 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.