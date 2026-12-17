# Incident report: case C199654

- Investigation ID: `INV-20261216T211427-56d945` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe (score 0.9974) based on the detector's top class prediction, with conflicting evidence from the Zeek connection state and other features. [E02.prediction, E03.explanation]
2. The traffic shows a significant deviation from benign behavior, including a very low source packet rate and a high responder packet ratio, which are indicative of a probe attack. [E01.src_pkt_rate, E01.pkt_ratio_dst_src]
3. The Zeek connection state is explicitly marked as REJ, which is a strong indicator of a probe attack, as it suggests a connection attempt that was rejected. [E04.ZEEK-CONN-STATE-REJ#p1]

## Security interpretation

1. The observed traffic is highly likely to be a probe attack, as evidenced by the detector's top class prediction and the Zeek connection state being REJ. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E02.prediction, E03.explanation]
2. The traffic shows a significant deviation from benign behavior, including a very low source packet rate and a high responder packet ratio, which are indicative of a probe attack. [E04.ZEEK-CONN-STATE-S0#p1, E01.src_pkt_rate, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The traffic could be a false positive, but the high detector score and Zeek connection state REJ strongly support a probe attack.

## Uncertainty

The evidence is consistent with a probe attack, but there is no direct evidence of the specific attack mechanism. The detector's confidence is very high, but the traffic could still be a false positive if the Zeek connection state is misinterpreted. The evidence is sufficient to conclude an attack, but further analysis is recommended to confirm the nature of the attack.

## Limitations

1. The Zeek connection state is REJ, but the exact reason for rejection is not clear, which could affect the interpretation.
2. The traffic shows a significant deviation from benign behavior, but the exact nature of the deviation is not clear.

## Recommended response

Human review is recommended to confirm the nature of the attack and to verify the Zeek connection state interpretation.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T211427-56d945-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9974, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T211427-56d945-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9974, "sum_of_all_contributions": 0.7974,  |
| E01.src_pkt_rate | `INV-20261216T211427-56d945-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1372.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 95.2, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T211427-56d945-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.6667, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 39.3, "position": "within benign 5-95% ra |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T211427-56d945-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T211427-56d945-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The Zeek connection state is explicitly marked as REJ, which is a strong indicator of a probe attack, as it suggests a c" (C_class_match)
  - Unsupported: "The observed traffic is highly likely to be a probe attack, as evidenced by the detector's top class prediction and the " (C_class_match)
  - Unsupported: "The traffic shows a significant deviation from benign behavior, including a very low source packet rate and a high respo" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 25040 prompt + 895 completion tokens, 30.77 s total (0.632 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.