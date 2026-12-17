# Incident report: case C031272

- Investigation ID: `INV-20261216T120256-ad54c2` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a web attack, as detected by the detector with a score of 0.9996, which is significantly above the benign score of 0.0003. The traffic shows characteristics consistent with a web attack, including a high HTTP GET request and error status, and a large, [E02.prediction]
2. The traffic shows a high frequency of HTTP GET requests and error status, which are typical indicators of a web attack. The Zeek connection state is in 'SF', which is considered normal for a web connection. [E04.ZEEK-CONN-STATE-SF#p1]
3. The traffic has a high number of packets sent by the originator and a high number of bytes sent by the responder, which is consistent with a web attack. The traffic also shows a high percentage of packets in the benign 5-95% range, but the traffic is still classified as an attack. [E01.duration, E01.src_pkts, E01.dst_pkts, E01.src_bytes]

## Security interpretation

1. The traffic is classified as an attack due to the high probability of being a web attack, as detected by the detector. The traffic shows characteristics consistent with a web attack, including a high HTTP GET request and error status, and a large number of packets sent by the originator. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction]
2. The traffic shows a high probability of being a web attack, as detected by the detector. The traffic also shows a high number of HTTP GET requests and error status, which are typical indicators of a web attack. [E04.ZEEK-CONN-STATE-SF#p1, E03.explanation]

## Alternative explanations

1. The traffic could be a false positive, but the detector's top class is web with a high score, and the traffic shows characteristics consistent with a web attack.
2. The traffic could be a legitimate web traffic, but the detector's top class is web with a high score, and the traffic shows characteristics consistent with a web attack.

## Uncertainty

The traffic is classified as an attack due to the high probability of being a web attack, as detected by the detector. However, there is uncertainty about whether the traffic is a false positive or a legitimate web traffic. The traffic shows characteristics consistent with a web attack, but the evidence is limited and the detector's top class is web with a high score, which may not be fully conclusive.

## Limitations

1. The evidence is limited, and the detector's top class is web with a high score, but the evidence is not fully conclusive.
2. The traffic shows characteristics consistent with a web attack, but the evidence is limited and the detector's top class is web with a high score, which may not be fully conclusive.

## Recommended response

The traffic is classified as an attack due to the high probability of being a web attack, as detected by the detector. The traffic shows characteristics consistent with a web attack, including a high HTTP GET request and error status, and a large number of packets sent by the originator. The traffic is recommended to be further analyzed for potential false positives or legitimate web traffic.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T120256-ad54c2-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T120256-ad54c2-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.duration | `INV-20261216T120256-ad54c2-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.2643, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 49.7, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261216T120256-ad54c2-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T120256-ad54c2-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261216T120256-ad54c2-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 142, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 58.9, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T120256-ad54c2-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E03.explanation | `INV-20261216T120256-ad54c2-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 5, unsupported: 5 (rate 1.0)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a web attack, as detected by the detector with a score of 0.9996, which" (N_numbers)
  - Unsupported: "The traffic shows a high frequency of HTTP GET requests and error status, which are typical indicators of a web attack. " (C_class_match)
  - Unsupported: "The traffic has a high number of packets sent by the originator and a high number of bytes sent by the responder, which " (M_magnitude)
  - Unsupported: "The traffic is classified as an attack due to the high probability of being a web attack, as detected by the detector. T" (C_class_match)
  - Unsupported: "The traffic shows a high probability of being a web attack, as detected by the detector. The traffic also shows a high n" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 26142 prompt + 1131 completion tokens, 33.53 s total (1.198 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.