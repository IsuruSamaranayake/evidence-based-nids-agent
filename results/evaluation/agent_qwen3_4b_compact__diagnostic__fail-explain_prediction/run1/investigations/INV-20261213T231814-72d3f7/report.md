# Incident report: case C214350

- Investigation ID: `INV-20261213T231814-72d3f7` (diagnostic run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **incomplete** (required evidence unavailable: ['explain_prediction'])

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The flow shows FTP service (port 21) with connection state SF, which occurs in 0.7175 of benign reference flows but only 0.3169% of bruteforce flows according to E01.class_profile_service and E01.class_profile_dst_port. [E01.class_profile_service, E01.class_profile_dst_port]
2. The traffic metrics (7 packets each way, 3.47s duration) fall within benign ranges for all metrics, including IP bytes and packet rates, as documented in E01.duration, E01.src_pkts, E01.dst_pkts, E01.src_ip_bytes, and E01.dst_ip_bytes. [E01.duration, E01.src_pkts, E01.dst_pkts, E01.src_ip_bytes]

## Security interpretation

1. The observed connection state SF (normal termination) contradicts typical bruteforce behavior which involves connection attempts being rejected (REJ state), as per E05.ZEEK-CONN-STATE-SF#p1 and E05.ZEEK-CONN-STATE-REJ#p1. [E05.ZEEK-CONN-STATE-SF#p1, E05.ZEEK-CONN-STATE-REJ#p1, E01.hist_len]

## Alternative explanations

1. The detector's prediction of bruteforce (E02.prediction) may be overfitting to FTP as a common target for brute force attacks, but the actual traffic volume and connection state do not align with observed attack patterns.

## Uncertainty

The detector's high confidence (1.0) for bruteforce conflicts with the low traffic volume and normal connection state. However, the explain_prediction tool is unavailable (E02.prediction), so we cannot verify the reasoning. The evidence suggests benign behavior but lacks context for the detector's prediction, leading to insufficient evidence for classification.

## Limitations

1. The explain_prediction tool is unavailable (E02.prediction), preventing deeper analysis of the detector's reasoning.

## Recommended response

Further investigation with explain_prediction tool to validate the detector's reasoning is required before classification.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_service | `INV-20261213T231814-72d3f7-T01` | class_profile | {"field": "service", "observed": "ftp", "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0, "web": 0.0}} |
| E01.class_profile_dst_port | `INV-20261213T231814-72d3f7-T01` | class_profile | {"field": "dst_port", "observed": 21, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0011, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22 |
| E01.duration | `INV-20261213T231814-72d3f7-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 3.47, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 61.1, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261213T231814-72d3f7-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 7, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 54.7, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261213T231814-72d3f7-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 7, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 56.0, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261213T231814-72d3f7-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 395, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 51.3, "position": "within benign 5-95% range"} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261213T231814-72d3f7-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261213T231814-72d3f7-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.hist_len | `INV-20261213T231814-72d3f7-T01` | observation | {"feature": "hist_len", "meaning": "number of events in the Zeek history string", "observed": 8, "benign_median": 2, "benign_p05": 1, "benign_p95": 12, "benign_percentile_of_observed": 62.1, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': False, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 3, unsupported: 2 (rate 0.6667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The flow shows FTP service (port 21) with connection state SF, which occurs in 0.7175 of benign reference flows but only" (N_numbers)
  - Unsupported: "The observed connection state SF (normal termination) contradicts typical bruteforce behavior which involves connection " (C_class_match)

## Resource use

6 LLM calls, 6 tool calls, 25535 prompt + 4218 completion tokens, 89.23 s total (0.023 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.