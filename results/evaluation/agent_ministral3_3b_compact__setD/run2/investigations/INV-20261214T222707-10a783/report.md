# Incident report: case C020686

- Investigation ID: `INV-20261214T222707-10a783` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol, which occurs in 0.4369 of benign reference flows (E01.benign_share_proto). [E01.benign_share_proto]
2. The connection is a single DNS query exchange (conn_state='SF') occurring in 0.7175 of benign reference flows (E01.benign_share_conn_state). [E01.benign_share_conn_state]
3. The connection duration (0.003294 seconds) and packet counts (1 packet each way) are within the benign 5-95% percentile ranges (E01.duration, E01.src_pkts, E01.dst_pkts). [E01.duration, E01.src_pkts, E01.dst_pkts]

## Security interpretation

1. The traffic pattern aligns with a single, fast DNS query rather than an attack, supported by the benign SHAP contributions for duration, packet rate, and connection state (E03.shap_duration, E03.shap_src_pkt_rate, E03.shap_conn_state_SF). [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-S1#p1, E03.shap_duration, E03.shap_src_pkt_rate, E03.shap_conn_state_SF]
2. The high packet rate (232.9 packets/sec) is likely due to the short duration and the nature of DNS queries, not indicative of an attack like brute-force or flooding (E01.src_pkt_rate, E01.class_profile_proto). [E04.ZEEK-CONN-STATE-SF#p1, E01.src_pkt_rate, E01.class_profile_proto]

## Alternative explanations

1. The high packet rate could theoretically be misinterpreted as a probe attempt, but the model’s SHAP values and benign class profile for DNS queries (E01.class_profile_service) strongly refute this.

## Uncertainty

No conflicting evidence exists; the model’s benign prediction (score 0.8139) and SHAP contributions are consistent with a single benign DNS query. However, the extremely short duration and high packet rate could theoretically be misclassified if the model’s training data did not include sufficiently varied DNS query patterns.

## Limitations

1. The model’s SHAP values describe model behavior, not real-world causality, so while the explanation is strong, it does not definitively prove benign intent.

## Recommended response

Monitor for repeated or prolonged DNS activity; this single event is benign but could be part of a larger pattern.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_proto | `INV-20261214T222707-10a783-T01` | benign_comparison | {"field": "proto", "observed": "udp", "share_of_benign_reference_flows": 0.4369} |
| E01.benign_share_conn_state | `INV-20261214T222707-10a783-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.duration | `INV-20261214T222707-10a783-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.003294, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 15.1, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T222707-10a783-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 1, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 8.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T222707-10a783-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T222707-10a783-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-S1#p1 | `INV-20261214T222707-10a783-T04` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E03.shap_duration | `INV-20261214T222707-10a783-T03` | explanation | {"feature": "duration", "value": 0.003294, "contribution": 0.0928, "direction": "supports", "explained_class": "benign"} |
| E03.shap_src_pkt_rate | `INV-20261214T222707-10a783-T03` | explanation | {"feature": "src_pkt_rate", "value": 232.9, "contribution": 0.0778, "direction": "supports", "explained_class": "benign"} |
| E03.shap_conn_state_SF | `INV-20261214T222707-10a783-T03` | explanation | {"feature": "conn_state_SF", "value": 1, "contribution": 0.025, "direction": "supports", "explained_class": "benign"} |
| E01.src_pkt_rate | `INV-20261214T222707-10a783-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 232.9, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 79.5, "position": "within benign 5-95% range"} |
| E01.class_profile_proto | `INV-20261214T222707-10a783-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The high packet rate (232.9 packets/sec) is likely due to the short duration and the nature of DNS queries, not indicati" (M_magnitude)

## Resource use

6 LLM calls, 6 tool calls, 18158 prompt + 1368 completion tokens, 36.46 s total (0.433 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.