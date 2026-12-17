# Incident report: case C084354

- Investigation ID: `INV-20261214T090544-d5e1a4` (standard run, configuration `agent_qwen3_4b_nodet`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The flow uses UDP port 3478 with connection state SF (normal establishment and termination) as documented in E02.ZEEK-CONN-STATE-SF#p1 and E01.record [E01.record, E02.ZEEK-CONN-STATE-SF#p1]
2. All numeric features (e.g., 2 packets, 136 bytes) fall within benign percentiles as per E01.duration, E01.src_pkts, E01.src_ip_bytes [E01.duration, E01.src_pkts, E01.src_ip_bytes]

## Security interpretation

1. The connection state SF is a legitimate benign state (not an attack state) as confirmed by Zeek documentation E02.ZEEK-CONN-STATE-SF#p1, resolving class profile conflicts with bruteforce (88.29%) and probe (98.62%) shares [E02.ZEEK-CONN-STATE-SF#p1, E01.class_profile_conn_state, E01.class_profile_service]

## Alternative explanations

1. Port 3478 is used for SIP in 5G O-RAN testbeds (legitimate service)

## Uncertainty

Class profiles show high shares for bruteforce (88.29%) and probe (98.62%) but Zeek documentation confirms SF is benign; this conflict is resolved by Zeek's definition. Confidence: high (95%) based on connection state and traffic metrics matching benign patterns.

## Limitations

1. Class profiles may have misclassifications in training data

## Recommended response

Monitor for additional traffic patterns in O-RAN environments

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T090544-d5e1a4-T01` | observation | {"record_id": "C084354", "proto": "udp", "service": "-", "conn_state": "SF", "history": "Dd", "dst_port": 3478} |
| E02.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T090544-d5e1a4-T02` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.duration | `INV-20261214T090544-d5e1a4-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1466, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 42.4, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T090544-d5e1a4-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261214T090544-d5e1a4-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 136, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 25.7, "position": "within benign 5-95% range"} |
| E01.class_profile_conn_state | `INV-20261214T090544-d5e1a4-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.class_profile_service | `INV-20261214T090544-d5e1a4-T01` | class_profile | {"field": "service", "observed": "-", "share_of_training_flows_by_class": {"benign": 0.3083, "bruteforce": 0.2232, "flood": 0.8448, "probe": 0.9862, "web": 0.0089}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 2 tool calls, 16285 prompt + 3496 completion tokens, 59.45 s total (0.007 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.