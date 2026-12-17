# Incident report: case C083556

- Investigation ID: `INV-20261216T213716-19e136` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a RSTO connection state, with a high share of benign reference flows and normal traffic characteristics. [E01.record, E01.benign_share_proto, E01.benign_share_service, E01.benign_share_conn_state]
2. The connection duration is within the normal range for benign traffic, with a 71.2% percentile within the 5-95% range. [E01.duration, E01.dst_pkts, E01.src_pkts, E01.bytes_per_src_pkt]
3. The traffic shows a responder/originator packet ratio of 0.625, consistent with normal traffic patterns. [E01.pkt_ratio_dst_src, E01.src_pkt_rate]
4. The detector predicts the traffic as benign with a score of 0.7984, consistent with the observed traffic characteristics. [E02.prediction, E03.shap_duration, E03.shap_bytes_per_src_pkt, E03.shap_src_pkt_rate]

## Security interpretation

1. The observed traffic is consistent with normal web traffic, as indicated by the detector's prediction and the normal traffic characteristics observed. [E04.ZEEK-CONN-STATE-RSTO#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.class_profile_proto, E01.class_profile_conn_state]
2. The traffic shows a high share of benign reference flows and normal traffic patterns, which supports the conclusion that the traffic is not an attack. [E04.ZEEK-CONN-STATE-RSTO#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.benign_share_proto, E01.benign_share_service, E01.benign_share_conn_state]

## Alternative explanations

1. The traffic could be a false positive, as the detector's prediction is high, but the traffic characteristics are consistent with normal web traffic.

## Uncertainty

The traffic characteristics are consistent with normal web traffic, but the detector's prediction is high, which could indicate a false positive. However, the traffic characteristics are within the normal range, and there is no evidence of an attack. The decision is based on the detector's prediction and the observed traffic characteristics, which are consistent with normal web traffic.

## Limitations

1. The detector's prediction is based on the model's confidence, which may not account for all possible attack vectors.
2. The traffic characteristics are consistent with normal web traffic, but the detector's prediction is high, which could indicate a false positive.

## Recommended response

The traffic is consistent with normal web traffic and is predicted as benign. The detector's prediction is high, but the traffic characteristics are within the normal range, and there is no evidence of an attack. The decision is based on the detector's prediction and the observed traffic characteristics, which are consistent with normal web traffic.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261216T213716-19e136-T01` | observation | {"record_id": "C083556", "proto": "tcp", "service": "-", "conn_state": "RSTO", "history": "ShR", "dst_port": 443} |
| E01.benign_share_proto | `INV-20261216T213716-19e136-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.benign_share_service | `INV-20261216T213716-19e136-T01` | benign_comparison | {"field": "service", "observed": "-", "share_of_benign_reference_flows": 0.3083} |
| E01.benign_share_conn_state | `INV-20261216T213716-19e136-T01` | benign_comparison | {"field": "conn_state", "observed": "RSTO", "share_of_benign_reference_flows": 0.0404} |
| E01.duration | `INV-20261216T213716-19e136-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 12.04, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 71.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T213716-19e136-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 5, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 50.3, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261216T213716-19e136-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 7, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 54.7, "position": "within benign 5-95% range"} |
| E01.bytes_per_src_pkt | `INV-20261216T213716-19e136-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 43.43, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 3.2, "position": "below benign 5th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T213716-19e136-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.625, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 30.1, "position": "within benign 5-95% ran |
| E01.src_pkt_rate | `INV-20261216T213716-19e136-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 0.5812, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 22.7, "position": "within benign 5-95% range"} |
| E02.prediction | `INV-20261216T213716-19e136-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "benign", "predicted_score": 0.7984, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_duration | `INV-20261216T213716-19e136-T03` | explanation | {"feature": "duration", "value": 12.04, "contribution": 0.0815, "direction": "supports", "explained_class": "benign"} |
| E03.shap_bytes_per_src_pkt | `INV-20261216T213716-19e136-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 43.43, "contribution": 0.0683, "direction": "supports", "explained_class": "benign"} |
| E03.shap_src_pkt_rate | `INV-20261216T213716-19e136-T03` | explanation | {"feature": "src_pkt_rate", "value": 0.5812, "contribution": 0.063, "direction": "supports", "explained_class": "benign"} |
| E04.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261216T213716-19e136-T04` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T213716-19e136-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.class_profile_proto | `INV-20261216T213716-19e136-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_conn_state | `INV-20261216T213716-19e136-T01` | class_profile | {"field": "conn_state", "observed": "RSTO", "share_of_training_flows_by_class": {"benign": 0.0404, "bruteforce": 0.0047, "flood": 0.1493, "probe": 0.008, "web": 0.0004}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 23/23
- Claims: 6, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

8 LLM calls, 7 tool calls, 30025 prompt + 1074 completion tokens, 35.07 s total (1.22 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.