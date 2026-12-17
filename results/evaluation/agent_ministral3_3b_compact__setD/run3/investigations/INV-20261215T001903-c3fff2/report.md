# Incident report: case C077118

- Investigation ID: `INV-20261215T001903-c3fff2` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | none |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP protocol, which occurs in 55.06% of benign reference flows (E01.benign_share_proto). [E01.benign_share_proto]
2. The connection is a DNS query/response exchange in the SF (establishment-termination) state, common in benign flows (E01.benign_share_service, E01.benign_share_conn_state, E04.ZEEK-CONN-STATE-SF#p1). [E01.benign_share_service, E01.benign_share_conn_state, E04.ZEEK-CONN-STATE-SF#p1]
3. Packet and byte metrics (e.g., src_pkts=12, dst_pkts=10, src_bytes=52, dst_bytes=216) fall within benign 5-95% ranges (E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes). [E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes]

## Security interpretation

1. The observed DNS traffic aligns with normal DNS resolution, supported by benign class profiles for TCP/DNS/SF (E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state). [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state]
2. The detector’s SHAP explanation (e.g., bytes_per_src_pkt=50.67, dst_bytes=216) all contribute positively to benign classification (E03.shap_bytes_per_src_pkt, E03.shap_dst_bytes). [E04.ZEEK-CONN-STATE-SF#p1, E03.shap_bytes_per_src_pkt, E03.shap_dst_bytes]

## Alternative explanations

1. No conflicting evidence exists for an attack class (e.g., no repeated connections, missing responses, or non-DNS traffic).
2. The detector’s prediction (score_benign=1.0) and SHAP values (E02.prediction, E03.explanation) strongly favor benign classification.

## Uncertainty

No missing evidence conflicts the benign assessment. The detector’s confidence (1.0) and all metrics align with benign DNS traffic.

## Limitations

1. The absence of HTTP or file transfer activity (irrelevant to DNS) does not rule out benign use in other contexts (e.g., non-HTTP DNS resolution).

## Recommended response

No further action required; the connection is benign DNS traffic.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_proto | `INV-20261215T001903-c3fff2-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.benign_share_service | `INV-20261215T001903-c3fff2-T01` | benign_comparison | {"field": "service", "observed": "dns", "share_of_benign_reference_flows": 0.3994} |
| E01.benign_share_conn_state | `INV-20261215T001903-c3fff2-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261215T001903-c3fff2-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.src_pkts | `INV-20261215T001903-c3fff2-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261215T001903-c3fff2-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261215T001903-c3fff2-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 52, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 32.5, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261215T001903-c3fff2-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 216, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 47.7, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261215T001903-c3fff2-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.class_profile_proto | `INV-20261215T001903-c3fff2-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261215T001903-c3fff2-T01` | class_profile | {"field": "service", "observed": "dns", "share_of_training_flows_by_class": {"benign": 0.3994, "bruteforce": 0.152, "flood": 0.0285, "probe": 0.0088, "web": 0.0069}} |
| E01.class_profile_conn_state | `INV-20261215T001903-c3fff2-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E03.shap_bytes_per_src_pkt | `INV-20261215T001903-c3fff2-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 50.67, "contribution": 0.0497, "direction": "supports", "explained_class": "benign"} |
| E03.shap_dst_bytes | `INV-20261215T001903-c3fff2-T03` | explanation | {"feature": "dst_bytes", "value": 216, "contribution": 0.0358, "direction": "supports", "explained_class": "benign"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 6 tool calls, 18055 prompt + 1202 completion tokens, 34.91 s total (0.463 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.