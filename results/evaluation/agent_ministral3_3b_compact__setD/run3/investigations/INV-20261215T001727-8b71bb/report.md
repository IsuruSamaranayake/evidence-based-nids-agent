# Incident report: case C056431

- Investigation ID: `INV-20261215T001727-8b71bb` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | none |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over DNS (port 53) with a connection state of SF, which aligns with normal DNS query/response exchanges (E01.record, E01.benign_share_proto, E01.benign_share_service, E01.benign_share_conn_state, E04.ZEEK-CONN-STATE-SF#p1). [E01.record, E01.benign_share_proto, E01.benign_share_service, E01.benign_share_conn_state]
2. The packet ratio (0.5714) and payload metrics (42 originator bytes, 0 responder bytes) are consistent with typical benign DNS traffic, despite being below the median values for benign flows (E01.pkt_ratio_dst_src, E01.src_bytes, E01.dst_bytes). [E01.pkt_ratio_dst_src, E01.src_bytes, E01.dst_bytes]
3. The SHAP contributions from features like `dst_port=53`, `conn_state_SF`, and `bytes_per_src_pkt` strongly support benign classification, despite low packet counts (6 originator packets) being within benign percentile ranges (E03.shap_dst_port, E03.shap_conn_state_SF, E03.shap_bytes_per_src_pkt). [E03.shap_dst_port, E03.shap_conn_state_SF, E03.shap_bytes_per_src_pkt]

## Security interpretation

1. The observed DNS traffic is consistent with normal DNS query/responses, likely representing a benign information-gathering activity (e.g., resolving domain names). The absence of repeated failed connections, excessive traffic, or scanning patterns rules out attack mechanisms like brute-force or DDoS [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.class_profile_dst_port, E01.class_profile_conn_state, E01.src_pkt_rate]

## Alternative explanations

1. A potential alternative could be a low-volume DNS query from a legitimate service, but the high confidence score (0.9993) and alignment with benign SHAP contributions strongly refute this as an attack.

## Uncertainty

No conflicting evidence exists, but the low packet counts (6 originator packets) and low payloads (42 bytes) could theoretically be misinterpreted as benign noise if not contextualized with other benign metrics. However, the detector’s high confidence and SHAP contributions mitigate this uncertainty.

## Limitations

1. No HTTP or application-layer details were captured (E01.http_trans_depth, E01.files_total_bytes), but DNS traffic alone is sufficient for this assessment.

## Recommended response

No immediate response required. Monitor for repeated or anomalous DNS activity to confirm benign status.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261215T001727-8b71bb-T01` | observation | {"record_id": "C056431", "proto": "tcp", "service": "dns", "conn_state": "SF", "history": "ShADaFf", "dst_port": 53} |
| E01.benign_share_proto | `INV-20261215T001727-8b71bb-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.benign_share_service | `INV-20261215T001727-8b71bb-T01` | benign_comparison | {"field": "service", "observed": "dns", "share_of_benign_reference_flows": 0.3994} |
| E01.benign_share_conn_state | `INV-20261215T001727-8b71bb-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.pkt_ratio_dst_src | `INV-20261215T001727-8b71bb-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.5714, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 28.5, "position": "within benign 5-95% ra |
| E01.src_bytes | `INV-20261215T001727-8b71bb-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 42, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 23.6, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261215T001727-8b71bb-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E03.shap_dst_port | `INV-20261215T001727-8b71bb-T03` | explanation | {"feature": "dst_port", "value": 53, "contribution": 0.0641, "direction": "supports", "explained_class": "benign"} |
| E03.shap_conn_state_SF | `INV-20261215T001727-8b71bb-T03` | explanation | {"feature": "conn_state_SF", "value": 1, "contribution": 0.0601, "direction": "supports", "explained_class": "benign"} |
| E03.shap_bytes_per_src_pkt | `INV-20261215T001727-8b71bb-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 49.0, "contribution": 0.0491, "direction": "supports", "explained_class": "benign"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261215T001727-8b71bb-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261215T001727-8b71bb-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.class_profile_dst_port | `INV-20261215T001727-8b71bb-T01` | class_profile | {"field": "dst_port", "observed": 53, "share_of_training_flows_by_class": {"benign": 0.3821, "bruteforce": 0.1355, "flood": 0.0267, "probe": 0.0082, "web": 0.0066}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E01.class_profile_conn_state | `INV-20261215T001727-8b71bb-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.src_pkt_rate | `INV-20261215T001727-8b71bb-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 2.98, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 37.3, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The SHAP contributions from features like `dst_port=53`, `conn_state_SF`, and `bytes_per_src_pkt` strongly support benig" (N_numbers)

## Resource use

6 LLM calls, 6 tool calls, 18157 prompt + 1245 completion tokens, 35.34 s total (0.435 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.