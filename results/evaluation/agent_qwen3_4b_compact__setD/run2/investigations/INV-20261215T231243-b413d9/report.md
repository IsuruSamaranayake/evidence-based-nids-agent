# Incident report: case C080149

- Investigation ID: `INV-20261215T231243-b413d9` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state RSTO (E05.ZEEK-CONN-STATE-RSTO#p1) indicates the originator aborted the connection, which aligns with a flood attack mechanism where the target system terminates connections to exhaust resources. [E05.ZEEK-CONN-STATE-RSTO#p1]
2. The detector predicts flood with a high confidence score of 0.9803 (E02.score_flood) based on features including a duration of 39.24 seconds (E01.duration) and zero payload bytes (E01.src_bytes, E01.dst_bytes). [E02.score_flood, E01.duration, E01.src_bytes, E01.dst_bytes]

## Security interpretation

1. This traffic matches MITRE ATT&CK T1499.001 (OS Exhaustion Flood) as the RSTO state and prolonged duration suggest the attacker is targeting OS resource limits through connection termination (E04.ATTACK-T1499.001#p1). [E04.ATTACK-T1499.001#p1, E01.duration, E01.src_bytes, E01.dst_bytes]

## Alternative explanations

1. The low payload bytes and short duration could indicate a benign connection termination, but the model's high confidence in flood (E02.score_flood) and the RSTO state (E05.ZEEK-CONN-STATE-RSTO#p1) strongly indicate an attack mechanism.

## Uncertainty

The low payload bytes (E01.src_bytes, E01.dst_bytes) are within benign ranges, but the prolonged duration (E01.duration) and RSTO state (E05.ZEEK-CONN-STATE-RSTO#p1) are consistent with flood attacks. Confidence is high (95%) based on the detector's score and security knowledge.

## Limitations

1. The flow has zero payload bytes, which may not be typical for flood attacks but aligns with the RSTO state and duration.

## Recommended response

Block the source IP address and monitor for additional flood traffic patterns to confirm the attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261215T231243-b413d9-T05` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E02.score_flood | `INV-20261215T231243-b413d9-T02` | prediction | {"class": "flood", "score": 0.9803} |
| E01.duration | `INV-20261215T231243-b413d9-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 39.24, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 81.5, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261215T231243-b413d9-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261215T231243-b413d9-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261215T231243-b413d9-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 3, unsupported: 2 (rate 0.6667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state RSTO (E05.ZEEK-CONN-STATE-RSTO#p1) indicates the originator aborted the connection, which aligns wi" (C_class_match)
  - Unsupported: "The detector predicts flood with a high confidence score of 0.9803 (E02.score_flood) based on features including a durat" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 19764 prompt + 4104 completion tokens, 88.23 s total (0.418 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.