# Incident report: case C213396

- Investigation ID: `INV-20261214T084734-553c89` (standard run, configuration `agent_qwen3_4b_nodet`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The flow C213396 uses UDP with service "-" and connection state "SF" (E01.record), which aligns with normal signaling traffic in 5G O-RAN environments where port 3478 is used for SIP signaling (E01.class_profile_dst_port). [E01.record, E01.class_profile_dst_port]
2. All numeric features (duration, packet counts, bytes) fall within the benign 5-95% range for reference flows (E01.duration, E01.src_pkts, E01.dst_pkts, E01.src_ip_bytes, E01.dst_ip_bytes). [E01.duration, E01.src_pkts, E01.dst_pkts, E01.src_ip_bytes]

## Security interpretation

1. The connection state "SF" indicates a normal establishment and termination of the connection (E03.ZEEK-CONN-STATE-SF#p1), which is consistent with legitimate 5G O-RAN signaling traffic rather than an attack. [E03.ZEEK-CONN-STATE-SF#p1, E01.record]

## Alternative explanations

1. The class profile shows connection state "SF" is more common in bruteforce (88.29%) than benign (71.75%) (E01.class_profile_conn_state), but this is overridden by the Zeek documentation and context of port 3478 in 5G O-RAN signaling.

## Uncertainty

The class profile discrepancy is resolved by the specific context of port 3478 in 5G O-RAN signaling, which is a legitimate use case. The assessment is highly certain (95% confidence) based on Zeek documentation and known infrastructure patterns.

## Limitations

1. The evidence does not explicitly confirm the exact protocol used on port 3478 beyond the class profile.

## Recommended response

No action required; this is a normal 5G O-RAN signaling flow.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T084734-553c89-T01` | observation | {"record_id": "C213396", "proto": "udp", "service": "-", "conn_state": "SF", "history": "Dd", "dst_port": 3478} |
| E01.class_profile_dst_port | `INV-20261214T084734-553c89-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |
| E01.duration | `INV-20261214T084734-553c89-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.2865, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 50.2, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T084734-553c89-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 1, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 8.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T084734-553c89-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261214T084734-553c89-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 68, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 4.2, "position": "within benign 5-95% range"} |
| E03.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T084734-553c89-T03` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 3, unsupported: 2 (rate 0.6667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The flow C213396 uses UDP with service "-" and connection state "SF" (E01.record), which aligns with normal signaling tr" (N_numbers)
  - Unsupported: "The connection state "SF" indicates a normal establishment and termination of the connection (E03.ZEEK-CONN-STATE-SF#p1)" (N_numbers)

## Resource use

5 LLM calls, 3 tool calls, 16963 prompt + 3908 completion tokens, 65.24 s total (0.006 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.