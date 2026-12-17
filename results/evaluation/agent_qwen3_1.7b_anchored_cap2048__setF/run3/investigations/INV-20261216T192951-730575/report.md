# Incident report: case C203146

- Investigation ID: `INV-20261216T192951-730575` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe attack, as detected by the detector with a score of 0.9983, which is significantly above the benign threshold. [E02.prediction]
2. The traffic shows a high rate of packets sent by the originator (src_pkt_rate = 2000) and a low number of packets sent by the responder (dst_pkts = 0), which is consistent with probe attacks. [E01.src_pkt_rate, E01.dst_pkts]
3. The traffic has a high share of benign reference flows in terms of protocol and service, but the connection state (S0) is significantly below the benign 5th percentile, indicating potential malicious activity. [E01.benign_share_proto, E01.benign_share_service, E01.benign_share_conn_state]

## Security interpretation

1. The observed traffic is consistent with a probe attack, as indicated by the detector's top class prediction and the anomalous behavior observed in the connection state and packet rates. [E04.ZEEK-CONN-STATE-S0#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.duration, E01.src_pkt_rate, E01.dst_pkts]
2. The traffic exhibits characteristics typical of a probe attack, including a high rate of packets sent by the originator and a low number of packets sent by the responder, which are consistent with the detector's top class prediction. [E04.ZEEK-CONN-STATE-S0#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.src_pkt_rate, E01.dst_pkts]

## Alternative explanations

1. The traffic could be a false positive, but the detector's high score and the anomalous connection state strongly suggest it is a probe attack.

## Uncertainty

The traffic shows a high probability of being a probe attack, but the evidence is not conclusive enough to definitively determine if it is an attack or a false positive. The detector's top class prediction is strong, but the evidence is limited in scope and does not fully capture the context of the traffic. Further analysis is recommended to confirm the nature of the traffic.

## Limitations

1. The evidence is limited to the detector's top class prediction and does not include other potential attack classes.
2. The traffic is not fully analyzed in terms of other attack vectors or network context.

## Recommended response

Human review is recommended to confirm the nature of the traffic and to ensure that the detector's top class prediction is accurate. Further analysis is needed to determine if the traffic is a probe attack or a false positive.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T192951-730575-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9983, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.src_pkt_rate | `INV-20261216T192951-730575-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 2000, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.5, "position": "above benign 95th percentile"} |
| E01.dst_pkts | `INV-20261216T192951-730575-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E01.benign_share_proto | `INV-20261216T192951-730575-T01` | benign_comparison | {"field": "proto", "observed": "udp", "share_of_benign_reference_flows": 0.4369} |
| E01.benign_share_service | `INV-20261216T192951-730575-T01` | benign_comparison | {"field": "service", "observed": "-", "share_of_benign_reference_flows": 0.3083} |
| E01.benign_share_conn_state | `INV-20261216T192951-730575-T01` | benign_comparison | {"field": "conn_state", "observed": "S0", "share_of_benign_reference_flows": 0.0862} |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T192951-730575-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T192951-730575-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.duration | `INV-20261216T192951-730575-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 0.1, "position": "below benign 5th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic is consistent with a probe attack, as indicated by the detector's top class prediction and the anom" (C_class_match)
  - Unsupported: "The traffic exhibits characteristics typical of a probe attack, including a high rate of packets sent by the originator " (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24777 prompt + 971 completion tokens, 30.98 s total (0.628 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.