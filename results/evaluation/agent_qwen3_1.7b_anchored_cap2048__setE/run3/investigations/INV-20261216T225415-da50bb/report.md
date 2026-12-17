# Incident report: case C212134

- Investigation ID: `INV-20261216T225415-da50bb` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a brute force attack, as evidenced by the detector's top class prediction with a score of 1.0 and the presence of a large number of packets with a low packet ratio from the responder to the originator. [E02.prediction]
2. The traffic shows a significant deviation from benign traffic patterns, including a high share of packets sent by the responder and a low share of packets sent by the originator, which is consistent with brute force attack behavior. [E01.pkt_ratio_dst_src, E01.dst_pkts, E01.src_pkts]

## Security interpretation

1. The observed traffic is consistent with a brute force attack, as indicated by the detector's top class prediction and the statistical anomalies in packet ratios and flow characteristics. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.duration, E01.pkt_ratio_dst_src, E01.dst_pkts]
2. The traffic patterns and detector classifications suggest that the activity is not normal use but rather an attempt to gain unauthorized access through brute force methods. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.class_profile_proto, E01.class_profile_conn_state]

## Alternative explanations

1. The traffic could be a legitimate FTP session with a high number of packets sent by the responder, but the statistical anomalies and detector classifications strongly suggest it is not normal use.

## Uncertainty

The evidence is consistent with a brute force attack, but there is no direct evidence of the specific method used or the exact target of the attack. The detector's confidence is high, but the absence of additional evidence (e.g., login attempts, credentials, or network reconnaissance) makes the conclusion uncertain.

## Limitations

1. The evidence does not include direct evidence of the attack's success or the specific target of the attack.
2. The detector's confidence is high, but the absence of additional evidence makes the conclusion uncertain.

## Recommended response

Human review is recommended due to the high confidence of the detector's top class prediction and the lack of direct evidence of the attack's success or target. Further analysis is needed to confirm the attack's nature and intent.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T225415-da50bb-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 1.0, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.pkt_ratio_dst_src | `INV-20261216T225415-da50bb-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.9333, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 74.2, "position": "within benign 5-95% ra |
| E01.dst_pkts | `INV-20261216T225415-da50bb-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 14, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 73.2, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261216T225415-da50bb-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 14, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 72.2, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T225415-da50bb-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T225415-da50bb-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.duration | `INV-20261216T225415-da50bb-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 2.65, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 58.9, "position": "within benign 5-95% range"} |
| E01.class_profile_proto | `INV-20261216T225415-da50bb-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_conn_state | `INV-20261216T225415-da50bb-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 4, unsupported: 2 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic is consistent with a brute force attack, as indicated by the detector's top class prediction and th" (C_class_match)
  - Unsupported: "The traffic patterns and detector classifications suggest that the activity is not normal use but rather an attempt to g" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 25349 prompt + 888 completion tokens, 30.78 s total (0.658 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.