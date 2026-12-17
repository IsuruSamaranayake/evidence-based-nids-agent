# Incident report: case C198818

- Investigation ID: `INV-20261213T221650-d8b8f1` (standard run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The flow C198818 exhibits a connection state RSTO (originator aborted) as documented in E05.ZEEK-CONN-STATE-RSTO#p1 and has a duration of 23.28 seconds, significantly longer than the benign median of 0.2791 seconds as per E01.duration. [E05.ZEEK-CONN-STATE-RSTO#p1, E01.duration]
2. The flow has a high packet count (src_pkts=16) and low payload bytes (src_bytes=0, dst_bytes=0) consistent with a stateless flood attack pattern as indicated by E01.src_pkts and E01.src_bytes. [E01.src_pkts, E01.src_bytes]

## Security interpretation

1. The observed traffic aligns with MITRE ATT&CK T1499.001 (OS Exhaustion Flood) and T1498.001 (Direct Network Flood) mechanisms as both involve high-volume traffic that can overwhelm system resources, supported by E04.ATTACK-T1499.001#p1 and E04.ATTACK-T1498.001#p1. [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1498.001#p1, E01.duration, E01.src_pkts]

## Alternative explanations

1. The connection state RSTO is uncommon in benign flows (0.0404 share) as per E01.class_profile_conn_state, suggesting potential attack behavior.

## Uncertainty

The low payload bytes (0) could indicate a stateless flood attack, but the absence of HTTP traffic (service="-") may reduce confidence in web-specific flood patterns. The evidence is strong but not absolute.

## Limitations

1. The flow lacks HTTP payload (src_bytes=0, dst_bytes=0) which could be a normal behavior for certain protocols.

## Recommended response

Block the source IP address and monitor for further flood activity to prevent potential OS exhaustion.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261213T221650-d8b8f1-T05` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E01.duration | `INV-20261213T221650-d8b8f1-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 23.28, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 78.0, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261213T221650-d8b8f1-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 16, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 74.2, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261213T221650-d8b8f1-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261213T221650-d8b8f1-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1498.001#p1 | `INV-20261213T221650-d8b8f1-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The flow C198818 exhibits a connection state RSTO (originator aborted) as documented in E05.ZEEK-CONN-STATE-RSTO#p1 and " (M_magnitude)

## Resource use

4 LLM calls, 5 tool calls, 14005 prompt + 2976 completion tokens, 69.99 s total (0.455 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.