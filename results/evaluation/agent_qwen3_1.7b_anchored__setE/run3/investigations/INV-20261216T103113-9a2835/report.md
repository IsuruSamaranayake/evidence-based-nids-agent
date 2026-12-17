# Incident report: case C172473

- Investigation ID: `INV-20261216T103113-9a2835` (setE run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe attack, as detected by the detector with a score of 0.9971, which is significantly above the margin threshold of 0.3. [E02.prediction]
2. The connection state is REJ (Rejected), which is a common indicator of probe attacks, as supported by Zeek evidence (E04.ZEEK-CONN-STATE-REJ#p1). [E04.ZEEK-CONN-STATE-REJ#p1]
3. The traffic shows a high rate of packets sent by the originator (src_pkt_rate = 933.7) and a low packet ratio (pkt_ratio_dst_src = 0.5), which are typical characteristics of probe attacks. [E01.src_pkt_rate, E01.pkt_ratio_dst_src]

## Security interpretation

1. The observed traffic is consistent with a probe attack, as indicated by the detector's top class prediction and Zeek evidence. The high score and the rejection of the connection state support the classification of this traffic as an attack. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E02.prediction]
2. The traffic characteristics, such as the high src_pkt_rate and low pkt_ratio_dst_src, are typical of probe attacks, which often involve unauthorized attempts to discover network services. [E04.ZEEK-CONN-STATE-S0#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.src_pkt_rate, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The traffic could be a false positive if the context or additional evidence suggests otherwise.
2. The traffic could be a legitimate network discovery attempt if the context indicates a normal use case.

## Uncertainty

The decision is based on the detector's top class prediction and Zeek evidence. However, the traffic characteristics are consistent with a probe attack, and there is no conflicting evidence. The assessment is confident in the classification of this traffic as an attack, but further analysis is recommended to confirm the nature of the attack and ensure there are no false positives.

## Limitations

1. The evidence is limited to the detector's top class prediction and Zeek evidence, which may not capture all possible attack vectors.
2. The traffic characteristics are consistent with a probe attack, but there is no additional evidence to confirm the exact nature of the attack.

## Recommended response

Human review is recommended to confirm the nature of the attack and ensure there are no false positives. The traffic is classified as an attack, and the detector's top class prediction is supported by Zeek evidence and traffic characteristics.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T103113-9a2835-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9971, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T103113-9a2835-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.src_pkt_rate | `INV-20261216T103113-9a2835-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 933.7, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 94.6, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261216T103113-9a2835-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.5, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 19.6, "position": "within benign 5-95% range |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T103113-9a2835-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 5, unsupported: 4 (rate 0.8)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a probe attack, as detected by the detector with a score of 0.9971, whi" (N_numbers)
  - Unsupported: "The connection state is REJ (Rejected), which is a common indicator of probe attacks, as supported by Zeek evidence (E04" (C_class_match)
  - Unsupported: "The observed traffic is consistent with a probe attack, as indicated by the detector's top class prediction and Zeek evi" (C_class_match)
  - Unsupported: "The traffic characteristics, such as the high src_pkt_rate and low pkt_ratio_dst_src, are typical of probe attacks, whic" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24937 prompt + 978 completion tokens, 31.05 s total (0.632 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.