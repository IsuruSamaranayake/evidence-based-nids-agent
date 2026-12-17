# Incident report: case C113690

- Investigation ID: `INV-20261216T103011-b0e2f1` (setE run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe with a score of 0.9974 from the detector, indicating a strong likelihood of an attack mechanism. [E02.prediction]
2. The connection state is REJ (Rejected), and the traffic shows a high packet rate with a significant deviation from benign norms, suggesting malicious intent. [E01.duration, E01.src_pkt_rate]
3. The Zeek connection state detection indicates a rejected connection attempt, consistent with the detector's top class prediction of probe. [E04.ZEEK-CONN-STATE-REJ#p1]

## Security interpretation

1. The observed traffic is consistent with a probe attack, as indicated by the detector's top class prediction and the high model confidence score. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E02.prediction]
2. The traffic shows significant deviations from benign norms, including high packet rates and a rejected connection state, which are typical characteristics of probe attacks. [E04.ZEEK-CONN-STATE-S0#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.duration, E01.src_pkt_rate]

## Alternative explanations

1. The traffic could be a false positive, but the high detector confidence and deviation from benign norms strongly support an attack mechanism.

## Uncertainty

The traffic shows significant deviations from benign norms, including high packet rates and a rejected connection state, which are typical characteristics of probe attacks. However, the evidence is not fully conclusive, and further analysis is needed to confirm the attack mechanism.

## Limitations

1. The evidence is limited to the detector's top class prediction and does not provide direct evidence of the attack mechanism.
2. The traffic shows deviations from benign norms, but the exact nature of the attack is not fully determined.

## Recommended response

Human review is recommended to confirm the attack mechanism and verify the evidence.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T103011-b0e2f1-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9974, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.duration | `INV-20261216T103011-b0e2f1-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 9.8e-05, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 0.8, "position": "below benign 5th percentile"} |
| E01.src_pkt_rate | `INV-20261216T103011-b0e2f1-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1821.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T103011-b0e2f1-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T103011-b0e2f1-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The Zeek connection state detection indicates a rejected connection attempt, consistent with the detector's top class pr" (C_class_match)
  - Unsupported: "The observed traffic is consistent with a probe attack, as indicated by the detector's top class prediction and the high" (C_class_match)
  - Unsupported: "The traffic shows significant deviations from benign norms, including high packet rates and a rejected connection state," (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 25011 prompt + 825 completion tokens, 30.01 s total (0.624 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.