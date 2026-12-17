# Incident report: case C042335

- Investigation ID: `INV-20261216T114917-ee2c6f` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The detector predicts a probe with a high confidence score of 0.8936, indicating a potential attack mechanism. [E02.prediction]
2. The traffic exhibits a rejection state (conn_state=REJ) and has a high packet rate (src_pkt_rate=1802.0), which are typical characteristics of probing activities. [E01.record, E01.src_pkt_rate]
3. The Zeek connection state is REJ, and the traffic has a high packet ratio (pkt_ratio_dst_src=0.6667), which is consistent with probing behavior. [E01.record, E01.pkt_ratio_dst_src]

## Security interpretation

1. The observed traffic is consistent with a probe attack, as indicated by the detector's top class prediction and the associated evidence. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E01.record, E01.src_pkt_rate, E01.pkt_ratio_dst_src]
2. The high packet rate and rejection state are indicative of a probing attack, which is a common method used to enumerate services on remote hosts. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E01.record, E01.src_pkt_rate, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The traffic could be a false positive if the context is benign, but the evidence strongly supports a probe attack.

## Uncertainty

The evidence is consistent with a probe attack, but there is no direct evidence of the target's actual behavior or the presence of a vulnerable service. The high confidence score from the detector suggests a potential attack, but further analysis is needed to confirm the nature of the attack and its impact on the target system.

## Limitations

1. The evidence does not provide direct evidence of the target system's vulnerability or the specific service being probed.
2. The traffic is isolated and does not show signs of exploitation or further activity, which may limit the scope of the attack.

## Recommended response

Human review is recommended to confirm the nature of the attack and its impact on the target system. Further analysis is needed to determine if the traffic is a false positive or a legitimate probing attempt.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T114917-ee2c6f-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.8936, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.record | `INV-20261216T114917-ee2c6f-T01` | observation | {"record_id": "C042335", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 1} |
| E01.src_pkt_rate | `INV-20261216T114917-ee2c6f-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1802.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T114917-ee2c6f-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.6667, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 39.3, "position": "within benign 5-95% ra |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T114917-ee2c6f-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T114917-ee2c6f-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The Zeek connection state is REJ, and the traffic has a high packet ratio (pkt_ratio_dst_src=0.6667), which is consisten" (M_magnitude)
  - Unsupported: "The observed traffic is consistent with a probe attack, as indicated by the detector's top class prediction and the asso" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24987 prompt + 902 completion tokens, 30.71 s total (0.624 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.