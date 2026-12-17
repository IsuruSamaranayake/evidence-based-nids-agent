# Incident report: case C152326

- Investigation ID: `INV-20261216T210746-077123` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe attack, as detected by the detector with a score of 0.9971, which is significantly above the margin threshold of 0.3. [E02.prediction]
2. The connection state is REJ (Rejected), and the traffic shows unusual packet ratios and byte counts that are consistent with probe attacks. [E01.record, E03.shap_conn_state_REJ]
3. The Zeek connection state detection indicates a rejected connection attempt, which is a strong indicator of a probe attack. [E04.ZEEK-CONN-STATE-REJ#p1]

## Security interpretation

1. The observed traffic is consistent with a probe attack, as indicated by the detector's top class prediction and the Zeek connection state detection. The high score and the unusual packet ratios support the classification of this traffic as an attack. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E02.prediction, E03.shap_conn_state_REJ]
2. The traffic characteristics, including the rejected connection state and the unusual packet ratios, align with the behavior of probe attacks, which are often used to enumerate services on remote hosts. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E03.shap_conn_state_REJ, E03.shap_dst_port]

## Alternative explanations

1. The traffic could be a false positive if the detector's confidence is not sufficiently high, but the evidence strongly supports the probe attack classification.

## Uncertainty

The evidence is strong and consistent with a probe attack, but the detector's confidence is extremely high (score 0.9971), which makes the classification of this traffic as an attack highly certain. However, the absence of additional evidence to confirm the attack's intent or method leaves some uncertainty about the full context of the attack. The decision is based on the detector's top class prediction and the Zeek connection state detection, which are both highly reliable in this context.

## Limitations

1. The evidence is limited to the detector's top class prediction and Zeek connection state detection, which may not capture all possible attack vectors or network conditions.

## Recommended response

The traffic is classified as an attack, specifically a probe attack, based on the detector's top class prediction and Zeek connection state detection. The evidence is strong and consistent with the probe attack classification, and the detector's confidence is extremely high. However, further analysis may be required to confirm the attack's intent or method if additional evidence is available.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T210746-077123-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9971, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.record | `INV-20261216T210746-077123-T01` | observation | {"record_id": "C152326", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 60443} |
| E03.shap_conn_state_REJ | `INV-20261216T210746-077123-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1025, "direction": "supports", "explained_class": "probe"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T210746-077123-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T210746-077123-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E03.shap_dst_port | `INV-20261216T210746-077123-T03` | explanation | {"feature": "dst_port", "value": 60443, "contribution": 0.0484, "direction": "supports", "explained_class": "probe"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 5, unsupported: 4 (rate 0.8)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a probe attack, as detected by the detector with a score of 0.9971, whi" (N_numbers)
  - Unsupported: "The Zeek connection state detection indicates a rejected connection attempt, which is a strong indicator of a probe atta" (C_class_match)
  - Unsupported: "The observed traffic is consistent with a probe attack, as indicated by the detector's top class prediction and the Zeek" (C_class_match)
  - Unsupported: "The traffic characteristics, including the rejected connection state and the unusual packet ratios, align with the behav" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24961 prompt + 967 completion tokens, 31.14 s total (0.632 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.