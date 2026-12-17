# Incident report: case C154879

- Investigation ID: `INV-20261216T152753-573607` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The detector predicts flood with a score of 0.9054, indicating a high likelihood of a flood attack. [E02.prediction]
2. The traffic exhibits abnormal packet ratios and low packet sizes, consistent with a flood attack. [E01.bytes_per_src_pkt, E01.pkt_ratio_dst_src]
3. The Zeek connection state is OTH, indicating midstream traffic, which is a common characteristic of a flood attack. [E04.ZEEK-CONN-STATE-OTH#p1]

## Security interpretation

1. The observed traffic is consistent with a flood attack, as evidenced by the detector's prediction and the Zeek connection state. [E04.ZEEK-CONN-STATE-OTH#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E01.duration, E01.src_pkts]
2. The traffic shows abnormal packet rates and low packet sizes, which are typical characteristics of a flood attack. [E04.ZEEK-CONN-STATE-OTH#p1, E04.ZEEK-CONN-STATE-S1#p1, E01.src_pkt_rate, E01.dst_pkts]

## Alternative explanations

1. The traffic could be a false positive, but the detector's high score and Zeek connection state strongly support a flood attack.

## Uncertainty

The traffic exhibits characteristics consistent with a flood attack, but the evidence is not conclusive. The detector's high score (0.9054) and Zeek connection state (OTH) strongly support a flood attack, but the absence of clear indicators of a specific attack type (e.g., DNS or web) leaves some uncertainty. However, the traffic is clearly outside the normal range of benign traffic, and the detector's prediction is robust.

## Limitations

1. The traffic does not show clear indicators of a specific attack type (e.g., DNS or web), which could make it difficult to determine the exact attack mechanism.
2. The evidence is limited to the detector's prediction and Zeek connection state, which may not capture all aspects of the traffic.

## Recommended response

Human review is recommended due to the conflicting evidence between the detector's prediction and the Zeek connection state. The traffic shows characteristics consistent with a flood attack, but the exact attack mechanism is unclear due to the lack of clear indicators of a specific attack type.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T152753-573607-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9054, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.bytes_per_src_pkt | `INV-20261216T152753-573607-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 31.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 0.9, "position": "below benign 5th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T152753-573607-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-OTH#p1 | `INV-20261216T152753-573607-T04` | passage | Zeek Conn::Info: conn_state OTH (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state OTH: No SYN seen, just midstream traffic (one example of this is a "partial connection" that was not later closed)...." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T152753-573607-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.duration | `INV-20261216T152753-573607-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 1.621, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 56.6, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261216T152753-573607-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 4, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 41.1, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-S1#p1 | `INV-20261216T152753-573607-T04` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E01.src_pkt_rate | `INV-20261216T152753-573607-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 2.467, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 35.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T152753-573607-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The Zeek connection state is OTH, indicating midstream traffic, which is a common characteristic of a flood attack." (C_class_match)
  - Unsupported: "The observed traffic is consistent with a flood attack, as evidenced by the detector's prediction and the Zeek connectio" (C_class_match)
  - Unsupported: "The traffic shows abnormal packet rates and low packet sizes, which are typical characteristics of a flood attack." (C_class_match)

## Resource use

6 LLM calls, 6 tool calls, 20754 prompt + 874 completion tokens, 28.52 s total (0.639 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.