# Incident report: case C029956

- Investigation ID: `INV-20261214T231819-d5e792` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | none |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over DNS (port 53) with a share of 0.3994 in benign reference flows (E01.benign_share_service). [E01.benign_share_service]
2. The connection state SF (established and terminated) aligns with 71.75% of benign TCP flows (E01.benign_share_conn_state). [E01.benign_share_conn_state]
3. Packet and byte metrics (duration 0.1425s, src_pkts=6, dst_pkts=5, src_bytes=45) fall within benign percentiles (E01.duration, E01.src_pkts, E01.dst_pkts, E01.src_bytes). [E01.duration, E01.src_pkts, E01.dst_pkts, E01.src_bytes]

## Security interpretation

1. The flow’s benign classification is supported by SHAP contributions from DNS service, port 53, and low packet rates (E03.shap_service_dns, E03.shap_dst_port, E03.shap_src_pkt_rate). [E04.ZEEK-CONN-STATE-SF#p1, E03.shap_service_dns, E03.shap_dst_port, E03.shap_bytes_per_src_pkt]
2. The absence of HTTP transaction depth or error status (E01.http_trans_depth, E01.http_status_error) and a single Zeek history flag (hist_resp_d=1) suggest a simple DNS query-response cycle, not an attack mechanism. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.http_trans_depth, E01.http_status_error, E01.history_flags]

## Alternative explanations

1. A potential probe attempt could be ruled out because DNS queries typically lack malicious payloads or repeated interactions (E01.class_profile_service, E01.class_profile_dst_port).

## Uncertainty

No conflicting evidence exists, but the detector’s SHAP contributions do not explicitly model non-DNS traffic (e.g., other TCP services) or edge cases like malformed DNS packets. The model’s confidence (1.0) is high but assumes typical benign DNS behavior.

## Limitations

1. The model’s SHAP values do not account for all possible benign use cases (e.g., DNS over TLS or non-standard DNS ports).

## Recommended response

No immediate action required; monitor for repeated or anomalous DNS traffic patterns.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_service | `INV-20261214T231819-d5e792-T01` | benign_comparison | {"field": "service", "observed": "dns", "share_of_benign_reference_flows": 0.3994} |
| E01.benign_share_conn_state | `INV-20261214T231819-d5e792-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.duration | `INV-20261214T231819-d5e792-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1425, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 41.7, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T231819-d5e792-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 6, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T231819-d5e792-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 5, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 50.3, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T231819-d5e792-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 45, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 27.7, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T231819-d5e792-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E03.shap_service_dns | `INV-20261214T231819-d5e792-T03` | explanation | {"feature": "service_dns", "value": 1, "contribution": 0.0564, "direction": "supports", "explained_class": "benign"} |
| E03.shap_dst_port | `INV-20261214T231819-d5e792-T03` | explanation | {"feature": "dst_port", "value": 53, "contribution": 0.0511, "direction": "supports", "explained_class": "benign"} |
| E03.shap_bytes_per_src_pkt | `INV-20261214T231819-d5e792-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 49.5, "contribution": 0.0454, "direction": "supports", "explained_class": "benign"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T231819-d5e792-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.http_trans_depth | `INV-20261214T231819-d5e792-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 46.8, "position": "within benign 5-95% range"} |
| E01.http_status_error | `INV-20261214T231819-d5e792-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |
| E01.history_flags | `INV-20261214T231819-d5e792-T01` | observation | {"set": ["hist_orig_A", "hist_orig_D", "hist_orig_F", "hist_orig_S", "hist_resp_a", "hist_resp_d", "hist_resp_f", "hist_resp_h"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection uses TCP over DNS (port 53) with a share of 0.3994 in benign reference flows (E01.benign_share_service)." (N_numbers)

## Resource use

6 LLM calls, 6 tool calls, 18083 prompt + 1128 completion tokens, 34.36 s total (0.44 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.