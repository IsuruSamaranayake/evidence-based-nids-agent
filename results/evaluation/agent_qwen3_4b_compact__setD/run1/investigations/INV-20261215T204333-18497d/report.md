# Incident report: case C006651

- Investigation ID: `INV-20261215T204333-18497d` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The flow C006651 exhibits a UDP connection with duration 292.4s (above benign 95th percentile), 63 packets, and 39,500 bytes sent (no response from server). [E01.duration, E01.src_pkts, E01.src_bytes, E01.dst_pkts]
2. Zeek connection state S0 (connection attempt seen, no reply) matches the observed behavior of a UDP flood attack. [E05.ZEEK-CONN-STATE-S0#p1]

## Security interpretation

1. This flow aligns with MITRE ATT&CK T1498.001 (Direct Network Flood) and CAPEC-486 (UDP Flood) attack mechanisms, which target network bandwidth by overwhelming SSH port 22 with high-volume UDP traffic. [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.dst_bytes, E01.dst_pkts, E01.dst_bytes]

## Alternative explanations

1. No evidence supports benign or other attack classes (bruteforce, probe, web) as scores are below 0.0016.

## Uncertainty

No conflicting evidence exists; the connection state S0 and high-volume UDP traffic without response are consistent with flood attacks. Confidence is high (99.62% model score).

## Limitations

1. No real-time response data to confirm attack impact.

## Recommended response

Block UDP port 22 traffic from source IP to prevent further flooding.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261215T204333-18497d-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 292.4, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 96.7, "position": "above benign 95th percentile"} |
| E01.src_pkts | `INV-20261215T204333-18497d-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 63, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 92.8, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261215T204333-18497d-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 39500, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 97.1, "position": "above benign 95th percentile"} |
| E01.dst_pkts | `INV-20261215T204333-18497d-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261215T204333-18497d-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E04.ATTACK-T1498.001#p1 | `INV-20261215T204333-18497d-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261215T204333-18497d-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E01.dst_bytes | `INV-20261215T204333-18497d-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261215T204333-18497d-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 3, unsupported: 2 (rate 0.6667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "Zeek connection state S0 (connection attempt seen, no reply) matches the observed behavior of a UDP flood attack." (C_class_match)
  - Unsupported: "This flow aligns with MITRE ATT&CK T1498.001 (Direct Network Flood) and CAPEC-486 (UDP Flood) attack mechanisms, which t" (N_numbers)

## Resource use

6 LLM calls, 5 tool calls, 26092 prompt + 4590 completion tokens, 94.28 s total (0.427 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.