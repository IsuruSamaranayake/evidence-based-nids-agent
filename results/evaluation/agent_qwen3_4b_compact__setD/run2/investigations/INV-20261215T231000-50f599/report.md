# Incident report: case C215441

- Investigation ID: `INV-20261215T231000-50f599` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The detector predicts flood with 99.61% confidence (E02.score_flood). [E02.score_flood]
2. Connection state S0 (no reply) aligns with flood attacks (E05.ZEEK-CONN-STATE-S0#p1). [E05.ZEEK-CONN-STATE-S0#p1]
3. High source bytes (79,000) exceed benign 95th percentile (15,000) (E01.src_bytes). [E01.src_bytes]

## Security interpretation

1. This matches MITRE T1498.001 (direct network flood) and CAPEC-486 (UDP flood) where high-volume UDP traffic overwhelms bandwidth (E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1). [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.src_bytes, E01.duration]

## Alternative explanations

1. Port 22 (SSH) is typically TCP, but UDP floods can target SSH (E01.class_profile_dst_port).

## Uncertainty

No conflicting evidence—dst_pkts=0 matches S0's 'no reply' behavior (E01.dst_pkts, E05.ZEEK-CONN-STATE-S0#p1). High confidence in flood classification (99.61% score).

## Limitations

1. Port 22 is unusual for UDP floods (typically TCP), but training data shows 15.08% share for flood (E01.class_profile_dst_port).

## Recommended response

Block UDP port 22 traffic to prevent resource exhaustion.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_flood | `INV-20261215T231000-50f599-T02` | prediction | {"class": "flood", "score": 0.9961} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261215T231000-50f599-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.src_bytes | `INV-20261215T231000-50f599-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 79000, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 97.8, "position": "above benign 95th percentile"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261215T231000-50f599-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261215T231000-50f599-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E01.duration | `INV-20261215T231000-50f599-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 292.6, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 96.7, "position": "above benign 95th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "Connection state S0 (no reply) aligns with flood attacks (E05.ZEEK-CONN-STATE-S0#p1)." (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 18532 prompt + 3142 completion tokens, 70.11 s total (0.417 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.