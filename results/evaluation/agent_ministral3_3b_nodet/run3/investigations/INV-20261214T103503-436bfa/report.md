# Incident report: case C170499

- Investigation ID: `INV-20261214T103503-436bfa` (standard run, configuration `agent_ministral3_3b_nodet`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection protocol (`proto= [E01.record, E01.benign_share_proto]
2. The HTTP transaction depth (`http_trans_depth=1`) and presence of `is_GET_mthd=1` and `http_status_error=1` exceed benign 95th percentiles, suggesting a single HTTP request/response cycle with error handling or file transfer activity. [E01.http_trans_depth, E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes]
3. The connection state (`conn_state= [E01.record, E03.ZEEK-CONN-STATE-SF#p1]
4. The packet and byte metrics (`src_pkts=12`, `dst_pkts=10`, `src_bytes=142`, `dst_bytes=686`) fall within benign 5-95% ranges, despite `files_total_bytes=459` exceeding the benign 95th percentile, likely due to file transfer or error response payloads. [E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes]

## Security interpretation

1. The observed traffic does not align with known attack mechanisms like HTTP flooding (CAPEC-469) or brute-force probing (class profile `proto= [E02.CAPEC-469#p1, E03.ZEEK-CONN-STATE-SF#p1, E01.class_profile_proto, E01.class_profile_conn_state]
2. The connection state (`SF`) and absence of rejected attempts (`conn_state= [E03.ZEEK-CONN-STATE-SF#p1, E03.ZEEK-CONN-STATE-REJ#p1, E01.record, E01.class_profile_conn_state]

## Alternative explanations

1. The `files_total_bytes=459` metric exceeds benign thresholds, but this could be due to legitimate file transfers or error responses rather than malicious activity.
2. The `is_GET_mthd=1` and `http_status_error=1` flags suggest a single HTTP request with error handling, which is common in benign web interactions.

## Uncertainty

The `files_total_bytes` metric exceeds benign percentiles, but no additional context (e.g., payload inspection, application-layer anomalies) confirms malicious intent. The decision relies on statistical alignment with benign class profiles and absence of attack-specific patterns.

## Limitations

1. No raw payload inspection or deeper HTTP analysis was performed to confirm the nature of the `files_total_bytes` or error response.
2. The `http_status_error=1` flag alone does not distinguish between benign error handling (e.g., 404, 500) and malicious activity.

## Recommended response

Monitor the flow for repeated or anomalous patterns. If this is part of a larger web traffic volume, consider correlating with other flows to rule out misclassified benign activity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T103503-436bfa-T01` | observation | {"record_id": "C170499", "proto": "tcp", "service": "http", "conn_state": "SF", "history": "ShADTadtfF", "dst_port": 80} |
| E01.benign_share_proto | `INV-20261214T103503-436bfa-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.http_trans_depth | `INV-20261214T103503-436bfa-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E01.is_GET_mthd | `INV-20261214T103503-436bfa-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261214T103503-436bfa-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261214T103503-436bfa-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E03.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T103503-436bfa-T03` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.src_pkts | `INV-20261214T103503-436bfa-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T103503-436bfa-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T103503-436bfa-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 142, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 58.9, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T103503-436bfa-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 686, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 67.4, "position": "within benign 5-95% range"} |
| E02.CAPEC-469#p1 | `INV-20261214T103503-436bfa-T02` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E01.class_profile_proto | `INV-20261214T103503-436bfa-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_conn_state | `INV-20261214T103503-436bfa-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E03.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T103503-436bfa-T03` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 20/20
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The packet and byte metrics (`src_pkts=12`, `dst_pkts=10`, `src_bytes=142`, `dst_bytes=686`) fall within benign 5-95% ra" (N_numbers)

## Resource use

5 LLM calls, 3 tool calls, 13380 prompt + 1496 completion tokens, 33.72 s total (0.006 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.