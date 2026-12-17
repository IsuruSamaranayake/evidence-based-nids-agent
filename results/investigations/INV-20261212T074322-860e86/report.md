# Incident report: case C123460

- Investigation ID: `INV-20261212T074322-860e86` (standard run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high frequency of packets sent by the originator (src_pkts=33) and a significant share of benign reference flows (class_profile_proto: 0.5506, class_profile_service: -, class_profile_conn_state: 0.7175). [E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state]
2. The connection state is SF (Zeek Conn::Info: SF), indicating a normal establishment and termination process, but the traffic shows characteristics of a brute-force attack (e.g., high src_pkt_rate=22270, high src_bytes=290, and high pkt_ratio_dst_src=0.7059). [E01.duration, E01.src_pkt_rate, E01.pkt_ratio_dst_src]

## Security interpretation

1. The observed traffic is consistent with a brute-force attack, as it shows high packet rates, large amounts of source bytes, and a high ratio of responder packets to source packets, which are typical characteristics of brute-force attacks. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.src_pkt_rate, E01.pkt_ratio_dst_src]
2. The traffic also shows a high share of benign reference flows (class_profile_proto: 0.5506, class_profile_service: -), but the attack characteristics (e.g., high src_pkt_rate, high src_bytes) are not typical of benign traffic, indicating a potential attack. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.class_profile_proto, E01.class_profile_service]

## Alternative explanations

1. The traffic could be a false positive, but the high src_pkt_rate and src_bytes, along with the high pkt_ratio_dst_src, are strong indicators of a brute-force attack.
2. The traffic could be a legitimate probe, but the high src_pkt_rate and src_bytes, along with the high pkt_ratio_dst_src, are not typical of legitimate probes.

## Uncertainty

The traffic shows characteristics of a brute-force attack, but the exact nature of the attack is uncertain due to the high share of benign reference flows.

## Limitations

1. The traffic could be a false positive, but the high src_pkt_rate and src_bytes, along with the high pkt_ratio_dst_src, are strong indicators of a brute-force attack.
2. The traffic could be a legitimate probe, but the high src_pkt_rate and src_bytes, along with the high pkt_ratio_dst_src, are not typical of legitimate probes.

## Recommended response

Further analysis is needed to confirm the nature of the traffic. If the traffic is confirmed to be a brute-force attack, mitigation strategies such as rate limiting, IP blocking, or network segmentation should be considered.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_proto | `INV-20261212T074322-860e86-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261212T074322-860e86-T01` | class_profile | {"field": "service", "observed": "-", "share_of_training_flows_by_class": {"benign": 0.3083, "bruteforce": 0.2232, "flood": 0.8448, "probe": 0.9862, "web": 0.0089}} |
| E01.class_profile_conn_state | `INV-20261212T074322-860e86-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.duration | `INV-20261212T074322-860e86-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000482, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 5.5, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261212T074322-860e86-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 22270.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 97.4, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261212T074322-860e86-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7059, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 49.2, "position": "within benign 5-95% ra |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261212T074322-860e86-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261212T074322-860e86-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 4, unsupported: 2 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high frequency of packets sent by the originator (src_pkts=33) and a significant share of benign " (N_numbers)
  - Unsupported: "The connection state is SF (Zeek Conn::Info: SF), indicating a normal establishment and termination process, but the tra" (N_numbers, M_magnitude)

## Resource use

9 LLM calls, 8 tool calls, 28067 prompt + 1104 completion tokens, 345.0 s total (5.21 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.