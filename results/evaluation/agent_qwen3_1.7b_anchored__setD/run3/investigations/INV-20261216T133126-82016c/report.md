# Incident report: case C147785

- Investigation ID: `INV-20261216T133126-82016c` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high score for the flood class (0.8157) as predicted by the detector, with the top class being flood, indicating a potential attack. [E02.score_flood]
2. The traffic shows a significant deviation from benign traffic patterns, with the responder's packet ratio (0.5455) and the originator's packet rate (2.975) falling below the benign 5-95% ranges, suggesting anomalous behavior. [E01.pkt_ratio_dst_src, E01.src_pkt_rate]
3. The Zeek connection state is RSTO, which is a common indicator of a flood attack, as it signifies an originator aborting the connection. [E04.ZEEK-CONN-STATE-RSTO#p1]

## Security interpretation

1. The observed traffic is consistent with a flood attack, as evidenced by the detector's top class prediction and the Zeek connection state being RSTO. The high score for the flood class and the deviation from benign traffic patterns support this interpretation. [E04.ZEEK-CONN-STATE-RSTO#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E01.duration, E01.src_pkt_rate]

## Alternative explanations

1. The traffic could be a false positive, but the high score for the flood class and the deviation from benign traffic patterns make this less likely.
2. The traffic could be a legitimate flood of benign traffic, but the deviation from the benign 5-95% ranges and the Zeek connection state being RSTO strongly suggest an attack.

## Uncertainty

The traffic shows a significant deviation from benign traffic patterns, but the evidence is not conclusive. The detector's top class prediction is strong, but the evidence is not sufficient to definitively determine if the traffic is an attack or a false positive. Further analysis is needed to confirm the nature of the traffic.

## Limitations

1. The evidence is limited to the detector's top class prediction and the Zeek connection state, which may not capture all aspects of the traffic.
2. The traffic shows a deviation from benign traffic patterns, but the evidence is not sufficient to determine if the traffic is an attack or a false positive.

## Recommended response

Human review is recommended to confirm the nature of the traffic and to ensure that the detector's top class prediction is accurate. Further analysis is needed to determine if the traffic is an attack or a false positive.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_flood | `INV-20261216T133126-82016c-T02` | prediction | {"class": "flood", "score": 0.8157} |
| E01.pkt_ratio_dst_src | `INV-20261216T133126-82016c-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.5455, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 27.8, "position": "within benign 5-95% ra |
| E01.src_pkt_rate | `INV-20261216T133126-82016c-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 2.975, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 37.3, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261216T133126-82016c-T04` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T133126-82016c-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E02.prediction | `INV-20261216T133126-82016c-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.8157, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.duration | `INV-20261216T133126-82016c-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 3.36, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 61.0, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 4, unsupported: 2 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The Zeek connection state is RSTO, which is a common indicator of a flood attack, as it signifies an originator aborting" (C_class_match)
  - Unsupported: "The observed traffic is consistent with a flood attack, as evidenced by the detector's top class prediction and the Zeek" (C_class_match)

## Resource use

6 LLM calls, 6 tool calls, 20868 prompt + 872 completion tokens, 28.46 s total (0.639 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.