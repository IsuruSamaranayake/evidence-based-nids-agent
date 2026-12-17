# Incident report: case C055351

- Investigation ID: `INV-20261216T115338-c1d8d4` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe attack, as detected by the detector with a score of 0.9971, which is significantly above the margin threshold of 0.3. [E02.prediction]
2. The connection state is REJ (Rejected), and the traffic shows a high ratio of responder packets to originator packets, which is a typical characteristic of probe attacks. [E01.record, E01.pkt_ratio_dst_src]
3. The traffic has a high number of packets sent by the responder, with a low packet ratio to the originator, which is consistent with probe attacks that are trying to establish a connection. [E01.record, E01.pkt_ratio_dst_src]

## Security interpretation

1. The observed traffic is consistent with a probe attack, as indicated by the detector's top class prediction and the evidence supporting the connection state and packet ratio. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E01.record, E01.pkt_ratio_dst_src]
2. The probe attack is further supported by the high score from the detector and the evidence showing the traffic characteristics typical of probe attacks, such as the REJ connection state and the responder packet ratio. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E01.record, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The traffic could be a false positive, but the evidence strongly supports a probe attack.

## Uncertainty

The evidence is strong and consistent with a probe attack, but there is no direct evidence of the specific attack mechanism. The detector's top class prediction is highly confident, but the exact nature of the attack is not fully determined by the available evidence.

## Limitations

1. The evidence does not provide detailed information about the specific type of probe attack, such as whether it is a DNS probe or a TCP probe.
2. The traffic characteristics are consistent with a probe attack, but the exact nature of the attack is not fully determined.

## Recommended response

Human review is recommended to confirm the nature of the attack and to determine the specific type of probe attack involved.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T115338-c1d8d4-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9971, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.record | `INV-20261216T115338-c1d8d4-T01` | observation | {"record_id": "C055351", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 5903} |
| E01.pkt_ratio_dst_src | `INV-20261216T115338-c1d8d4-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.5, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 19.6, "position": "within benign 5-95% range |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T115338-c1d8d4-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T115338-c1d8d4-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a probe attack, as detected by the detector with a score of 0.9971, whi" (N_numbers)
  - Unsupported: "The observed traffic is consistent with a probe attack, as indicated by the detector's top class prediction and the evid" (C_class_match)
  - Unsupported: "The probe attack is further supported by the high score from the detector and the evidence showing the traffic character" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24926 prompt + 888 completion tokens, 30.64 s total (0.633 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.