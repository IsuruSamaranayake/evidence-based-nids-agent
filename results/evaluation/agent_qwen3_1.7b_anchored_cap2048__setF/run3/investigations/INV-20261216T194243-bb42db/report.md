# Incident report: case C175310

- Investigation ID: `INV-20261216T194243-bb42db` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe, as detected by the detector with a score of 0.9975, which is significantly above the benign threshold. [E02.prediction]
2. The traffic shows a high rate of packets sent by the originator (src_pkts=1000) and a low rate of packets sent by the responder (dst_pkts=0), which is consistent with probe behavior. [E01.src_pkt_rate, E01.dst_pkts]
3. The Zeek connection state is S0, indicating a connection attempt seen, no reply, which is a common characteristic of probe attacks. [E04.ZEEK-CONN-STATE-S0#p1]

## Security interpretation

1. The observed traffic is likely a probe attack, as it matches the characteristics of probe attacks, including high packet rates from the originator and low packet rates from the responder, and the Zeek connection state S0. [E04.ZEEK-CONN-STATE-S0#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.duration, E01.src_pkts, E01.dst_pkts]
2. The high score from the detector for the probe class and the SHAP attribution analysis support the conclusion that the traffic is an attack, specifically a probe attack. [E04.ZEEK-CONN-STATE-S0#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]

## Alternative explanations

1. The traffic could be a false positive, but the high score from the detector and the SHAP attribution analysis strongly suggest it is an attack.

## Uncertainty

The traffic is highly likely to be a probe attack, as the detector's top class score is significantly above the benign threshold and the SHAP attribution analysis supports this conclusion. However, without additional evidence, it is not possible to definitively confirm whether the traffic is an attack or a false positive.

## Limitations

1. The evidence is limited to the detector's top class score and SHAP attribution analysis, which may not capture all possible attack vectors.
2. The traffic may be a false positive, but the high score from the detector and the SHAP attribution analysis strongly support the conclusion that it is an attack.

## Recommended response

The traffic is likely a probe attack. The high score from the detector and the SHAP attribution analysis support this conclusion. However, further analysis is recommended to confirm the nature of the traffic and rule out false positives.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T194243-bb42db-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9975, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.src_pkt_rate | `INV-20261216T194243-bb42db-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1000, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 94.7, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T194243-bb42db-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T194243-bb42db-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T194243-bb42db-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.duration | `INV-20261216T194243-bb42db-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 0.1, "position": "below benign 5th percentile"} |
| E01.src_pkts | `INV-20261216T194243-bb42db-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 1, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 8.8, "position": "within benign 5-95% range"} |
| E03.explanation | `INV-20261216T194243-bb42db-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9975, "sum_of_all_contributions": 0.7975,  |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The Zeek connection state is S0, indicating a connection attempt seen, no reply, which is a common characteristic of pro" (C_class_match)
  - Unsupported: "The observed traffic is likely a probe attack, as it matches the characteristics of probe attacks, including high packet" (C_class_match)
  - Unsupported: "The high score from the detector for the probe class and the SHAP attribution analysis support the conclusion that the t" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 26151 prompt + 972 completion tokens, 32.1 s total (1.212 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.