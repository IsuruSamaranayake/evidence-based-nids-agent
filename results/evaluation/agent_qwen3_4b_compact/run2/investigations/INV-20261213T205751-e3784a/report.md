# Incident report: case C213396

- Investigation ID: `INV-20261213T205751-e3784a` (standard run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The flow (C213396) has connection state 'SF' which is a normal establishment and termination as per Zeek documentation (E04.ZEEK-CONN-STATE-SF#p1). [E04.ZEEK-CONN-STATE-SF#p1]
2. The UDP service ('-') occurs in 30.83% of benign reference flows (E01.benign_share_service). [E01.benign_share_service]
3. All numeric features (e.g., duration, packet rates) fall within benign percentiles (E01.duration, E01.src_pkts, E01.src_bytes). [E01.duration, E01.src_pkts, E01.src_bytes]

## Security interpretation

1. The flow aligns with benign signaling traffic (UDP port 3478) as observed in normal network operations (E01.class_profile_dst_port). [E04.ZEEK-CONN-STATE-SF#p1, E01.class_profile_dst_port]

## Alternative explanations

1. No alternative explanations found

## Uncertainty

All evidence aligns with benign profiles; no conflicting data exists. Confidence: high (95%).

## Limitations

1. No evidence of attack mechanisms observed

## Recommended response

No action required

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261213T205751-e3784a-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.benign_share_service | `INV-20261213T205751-e3784a-T01` | benign_comparison | {"field": "service", "observed": "-", "share_of_benign_reference_flows": 0.3083} |
| E01.duration | `INV-20261213T205751-e3784a-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.2865, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 50.2, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261213T205751-e3784a-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 1, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 8.8, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261213T205751-e3784a-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 40, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 20.4, "position": "within benign 5-95% range"} |
| E01.class_profile_dst_port | `INV-20261213T205751-e3784a-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 4 tool calls, 18962 prompt + 3602 completion tokens, 74.63 s total (0.442 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.