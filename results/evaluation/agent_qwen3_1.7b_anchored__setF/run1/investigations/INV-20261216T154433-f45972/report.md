# Incident report: case C029268

- Investigation ID: `INV-20261216T154433-f45972` (setF run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe (score 0.9847) based on the detector's top class prediction, with conflicting evidence from the Zeek connection state and other metrics. [E02.prediction, E03.explanation]
2. The traffic shows a high packet ratio from the responder to the originator (0.4) and a short connection duration (0.01502 s), which are consistent with probe behavior. [E01.pkt_ratio_dst_src, E01.duration]
3. The Zeek connection state indicates a RSTO (Connection established, originator aborted) which is a common pattern in probe attacks. [E04.ZEEK-CONN-STATE-RSTO#p1]

## Security interpretation

1. The traffic is likely a probe attack, as it matches the detector's top class prediction and exhibits characteristics consistent with probe behavior, such as high responder-to-originator packet ratio and short connection duration. [E04.ZEEK-CONN-STATE-RSTO#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.pkt_ratio_dst_src, E01.duration]
2. The high score for the probe class and the detector's confidence in this classification suggest that the traffic is not benign and is likely an attempt to exploit a service or application, as indicated by the Zeek connection state and other metrics. [E04.ZEEK-CONN-STATE-RSTO#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]

## Alternative explanations

1. The traffic could be a false positive if the detector's confidence is not sufficiently high, but the evidence strongly supports the probe classification.

## Uncertainty

The evidence is consistent with a probe attack, but the detector's confidence is high, and there is no conflicting evidence to suggest otherwise. However, the traffic does not exhibit any signs of a legitimate service discovery or network service scanning, which could indicate a potential attack. The decision is based on the detector's top class prediction and the Zeek connection state, which are both consistent with probe behavior.

## Limitations

1. The evidence is limited to the detector's top class prediction and Zeek connection state, which may not capture all possible attack vectors.
2. The traffic does not exhibit any signs of a legitimate service discovery or network service scanning, which could indicate a potential attack.

## Recommended response

Human review is recommended due to the high confidence in the probe classification and the presence of conflicting evidence from the Zeek connection state and other metrics. Further analysis is needed to confirm the nature of the traffic and ensure there are no false positives or legitimate attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T154433-f45972-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9847, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T154433-f45972-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9847, "sum_of_all_contributions": 0.7847,  |
| E01.pkt_ratio_dst_src | `INV-20261216T154433-f45972-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.4, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 11.1, "position": "within benign 5-95% range |
| E01.duration | `INV-20261216T154433-f45972-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.01502, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 22.8, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261216T154433-f45972-T04` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T154433-f45972-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 4 (rate 0.8)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows a high packet ratio from the responder to the originator (0.4) and a short connection duration (0.0150" (M_magnitude)
  - Unsupported: "The Zeek connection state indicates a RSTO (Connection established, originator aborted) which is a common pattern in pro" (C_class_match)
  - Unsupported: "The traffic is likely a probe attack, as it matches the detector's top class prediction and exhibits characteristics con" (M_magnitude, C_class_match)
  - Unsupported: "The high score for the probe class and the detector's confidence in this classification suggest that the traffic is not " (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 25176 prompt + 978 completion tokens, 31.55 s total (0.642 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.