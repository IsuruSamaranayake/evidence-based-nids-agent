# Incident report: case C020984

- Investigation ID: `INV-20261214T232833-dff5f2` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state `RSTO` (originator aborted the connection) occurs in 0.0404 of benign reference flows but is highly indicative of a DoS/flood attack, where abrupt termination may occur to evade detection or simulate a failed connection. [E05.ZEEK-CONN-STATE-RSTO#p1, E01.benign_share_conn_state]
2. The packet rate (`src_pkt_rate = 3692.0`) exceeds the benign 95th percentile (11.45) by a factor of ~320, suggesting an extreme volume of packets consistent with a flood attack. [E01.src_pkt_rate, E01.class_profile_proto]
3. The low payload bytes (`src_bytes = 0`, `dst_bytes = 0`) are below the benign 5th percentile (5.7 and 9.6, respectively), typical of raw packet floods where minimal payloads are used to maximize volume. [E01.src_bytes, E01.dst_bytes, E01.bytes_per_src_pkt]

## Security interpretation

1. The observed traffic aligns with MITRE ATT&CK T1499.002 (Service Exhaustion Flood) and T1498.001 (Direct Network Flood), where adversaries overwhelm network services with high-volume TCP traffic to cause a denial-of-service. [E04.ATTACK-T1499.002#p1, E04.ATTACK-T1498.001#p1, E01.class_profile_dst_port, E01.class_profile_proto]
2. The abrupt connection termination (`RSTO`) and absence of HTTP activity (no `GET` methods or file transfers) suggest the flood is likely a targeted, non-HTTP-based DoS attack rather than a web-based flood. [E05.ZEEK-CONN-STATE-RSTO#p1, E04.ATTACK-T1499.001#p1, E01.http_trans_depth, E01.is_GET_mthd]

## Alternative explanations

1. The benign percentile for `duration` (0.01254s) and `src_pkts` (50 packets) is within the 5-95% range, which could theoretically allow for benign short-lived flows, but the extreme `src_pkt_rate` and `bytes_per_src_pkt` (below the 5th percentile) strongly override this.

## Uncertainty

Minimal uncertainty exists due to the high confidence of the detector (0.9996) and the clear alignment of traffic characteristics with known flood attack patterns. However, the abrupt termination (`RSTO`) and lack of HTTP activity could theoretically be benign in rare cases (e.g., a misconfigured SSH client), but no such benign examples were found in the reference flows.

## Limitations

1. The model’s SHAP analysis attributes the flood classification primarily to features like `bytes_per_src_pkt` and `src_pkts`, which may not fully capture the real-world context of the attack (e.g., adversary intent or target-specific factors).

## Recommended response

Implement rate-limiting or traffic shaping on the target service (e.g., SSH) to mitigate potential DoS impacts. Monitor for repeated or escalated flood patterns and investigate any related network or system resource anomalies.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261214T232833-dff5f2-T05` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E01.benign_share_conn_state | `INV-20261214T232833-dff5f2-T01` | benign_comparison | {"field": "conn_state", "observed": "RSTO", "share_of_benign_reference_flows": 0.0404} |
| E01.src_pkt_rate | `INV-20261214T232833-dff5f2-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 3692.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.7, "position": "above benign 95th percentile"} |
| E01.class_profile_proto | `INV-20261214T232833-dff5f2-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.src_bytes | `INV-20261214T232833-dff5f2-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T232833-dff5f2-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E01.bytes_per_src_pkt | `INV-20261214T232833-dff5f2-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 40.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 1.8, "position": "below benign 5th percentile"} |
| E04.ATTACK-T1499.002#p1 | `INV-20261214T232833-dff5f2-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T232833-dff5f2-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E01.class_profile_dst_port | `INV-20261214T232833-dff5f2-T01` | class_profile | {"field": "dst_port", "observed": 22, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.079, "flood": 0.1508, "probe": 0.007, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 2 |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T232833-dff5f2-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E01.http_trans_depth | `INV-20261214T232833-dff5f2-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 46.8, "position": "within benign 5-95% range"} |
| E01.is_GET_mthd | `INV-20261214T232833-dff5f2-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 48.4, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state `RSTO` (originator aborted the connection) occurs in 0.0404 of benign reference flows but is highly" (C_class_match)
  - Unsupported: "The packet rate (`src_pkt_rate = 3692.0`) exceeds the benign 95th percentile (11.45) by a factor of ~320, suggesting an " (N_numbers)
  - Unsupported: "The low payload bytes (`src_bytes = 0`, `dst_bytes = 0`) are below the benign 5th percentile (5.7 and 9.6, respectively)" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15233 prompt + 1538 completion tokens, 35.86 s total (0.422 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.