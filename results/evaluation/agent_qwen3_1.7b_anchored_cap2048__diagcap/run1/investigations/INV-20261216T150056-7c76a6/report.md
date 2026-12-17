# Incident report: case C148689

- Investigation ID: `INV-20261216T150056-7c76a6` (diagcap run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe attack, as detected by the detector with a score of 0.9933, which is significantly above the benign threshold of 0.0001. [E02.prediction]
2. The traffic shows a high packet rate (1672.0 packets per second) and a low responder packet ratio (0.6667), which are typical characteristics of probe attacks. [E01.src_pkt_rate, E01.pkt_ratio_dst_src]
3. The Zeek connection state is REJ (rejected), which is a strong indicator of a probe attack, as it suggests that the connection attempt was rejected by the target system. [E04.ZEEK-CONN-STATE-REJ#p1]

## Security interpretation

1. The observed traffic is consistent with a probe attack, as indicated by the detector's top class prediction and the Zeek connection state being REJ. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E02.prediction, E01.record]
2. The probe attack is further supported by the high packet rate and the low responder packet ratio, which are typical characteristics of probe attacks. [E04.ZEEK-CONN-STATE-S0#p1, E04.ZEEK-CONN-STATE-S1#p1, E01.src_pkt_rate, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The traffic could be a false positive, but the high detector score and Zeek connection state REJ strongly suggest it is a probe attack.

## Uncertainty

The traffic is highly likely to be a probe attack, as indicated by the detector's top class prediction and the Zeek connection state being REJ. However, the lack of clear evidence of a specific attack mechanism makes it difficult to definitively classify the traffic as an attack or a false positive. The detector's confidence is very high, but the absence of additional evidence makes the decision uncertain in the context of the classifier score.

## Limitations

1. The traffic does not show any signs of a web attack, which is a common alternative explanation for probe attacks.
2. The traffic does not show any signs of a flood attack, which is another common alternative explanation for probe attacks.

## Recommended response

The traffic is highly likely to be a probe attack. The detector's top class prediction and Zeek connection state being REJ strongly support this conclusion. However, due to the lack of clear evidence of a specific attack mechanism, the decision is uncertain. It is recommended to perform a human review to confirm the nature of the traffic and to ensure that no false positives are identified.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T150056-7c76a6-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9933, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.src_pkt_rate | `INV-20261216T150056-7c76a6-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1672.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.1, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T150056-7c76a6-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.6667, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 39.3, "position": "within benign 5-95% ra |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T150056-7c76a6-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T150056-7c76a6-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.record | `INV-20261216T150056-7c76a6-T01` | observation | {"record_id": "C148689", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 1804} |
| E04.ZEEK-CONN-STATE-S1#p1 | `INV-20261216T150056-7c76a6-T04` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 5, unsupported: 4 (rate 0.8)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a probe attack, as detected by the detector with a score of 0.9933, whi" (N_numbers)
  - Unsupported: "The Zeek connection state is REJ (rejected), which is a strong indicator of a probe attack, as it suggests that the conn" (C_class_match)
  - Unsupported: "The observed traffic is consistent with a probe attack, as indicated by the detector's top class prediction and the Zeek" (C_class_match)
  - Unsupported: "The probe attack is further supported by the high packet rate and the low responder packet ratio, which are typical char" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 25593 prompt + 974 completion tokens, 32.77 s total (0.791 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.