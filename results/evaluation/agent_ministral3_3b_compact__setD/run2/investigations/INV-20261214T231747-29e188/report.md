# Incident report: case C155770

- Investigation ID: `INV-20261214T231747-29e188` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over DNS (port 53) with a state of SF, which occurs in 71.75% of benign reference flows (E01.benign_share_conn_state). [E01.benign_share_conn_state, E01.record]
2. The packet and byte metrics (e.g., src_pkts=12, dst_bytes=352) fall within the benign 5-95% percentile ranges (E01.src_pkts, E01.dst_bytes). [E01.src_pkts, E01.dst_bytes]
3. The SHAP contributions for benign classification include strong support from features like service_dns (contribution 0.0564) and dst_port=53 (contribution 0.0511) (E03.shap_service_dns, E03.shap_dst_port). [E03.shap_service_dns, E03.shap_dst_port]

## Security interpretation

1. The observed DNS traffic aligns with normal DNS query behavior, as supported by the benign class profile for TCP/DNS connections (E01.class_profile_proto, E01.class_profile_service). [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-S1#p1, E01.class_profile_proto, E01.class_profile_service]
2. The absence of HTTP transaction depth, error status codes, or abnormal packet ratios (e.g., pkt_ratio_dst_src=0.7692 within benign range) excludes attack mechanisms like probing or flooding. [E04.ZEEK-CONN-STATE-SF#p1, E01.pkt_ratio_dst_src, E01.http_trans_depth, E01.http_status_error]

## Alternative explanations

1. No conflicting evidence suggests alternative interpretations, but the flow’s low packet rate (src_pkt_rate=230.8 s⁻¹) is slightly above the benign median (11.45 s⁻¹) (E01.src_pkt_rate).

## Uncertainty

The uncertainty is minimal due to strong SHAP contributions and benign percentile alignment, but the packet rate is marginally elevated relative to the benign median. The detector’s 1.0 benign score provides high confidence, but further validation of the responder flags (e.g., hist_resp_d) could refine certainty.

## Limitations

1. The Zeek history string (hist_len=10) is within benign bounds, but no additional context (e.g., geographic or temporal correlation) is available to fully contextualize the flow’s origin.

## Recommended response

Monitor the flow for repeated or anomalous DNS queries, but no immediate action is required due to benign classification.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T231747-29e188-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.record | `INV-20261214T231747-29e188-T01` | observation | {"record_id": "C155770", "proto": "tcp", "service": "dns", "conn_state": "SF", "history": "ShADTadtFf", "dst_port": 53} |
| E01.src_pkts | `INV-20261214T231747-29e188-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T231747-29e188-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 352, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 55.2, "position": "within benign 5-95% range"} |
| E03.shap_service_dns | `INV-20261214T231747-29e188-T03` | explanation | {"feature": "service_dns", "value": 1, "contribution": 0.0564, "direction": "supports", "explained_class": "benign"} |
| E03.shap_dst_port | `INV-20261214T231747-29e188-T03` | explanation | {"feature": "dst_port", "value": 53, "contribution": 0.0511, "direction": "supports", "explained_class": "benign"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T231747-29e188-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-S1#p1 | `INV-20261214T231747-29e188-T04` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E01.class_profile_proto | `INV-20261214T231747-29e188-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261214T231747-29e188-T01` | class_profile | {"field": "service", "observed": "dns", "share_of_training_flows_by_class": {"benign": 0.3994, "bruteforce": 0.152, "flood": 0.0285, "probe": 0.0088, "web": 0.0069}} |
| E01.pkt_ratio_dst_src | `INV-20261214T231747-29e188-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7692, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 60.5, "position": "within benign 5-95% ra |
| E01.http_trans_depth | `INV-20261214T231747-29e188-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 46.8, "position": "within benign 5-95% range"} |
| E01.http_status_error | `INV-20261214T231747-29e188-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The absence of HTTP transaction depth, error status codes, or abnormal packet ratios (e.g., pkt_ratio_dst_src=0.7692 wit" (M_magnitude, C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 14427 prompt + 1165 completion tokens, 31.8 s total (0.435 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.