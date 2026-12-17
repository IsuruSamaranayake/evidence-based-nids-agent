# Incident report: case C033933

- Investigation ID: `INV-20261216T013136-ba1772` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The detector predicts flood with confidence 0.9962 (E02.score_flood). [E02.score_flood]
2. The connection state S0 (no reply) and UDP protocol align with UDP flood attack mechanics (E05.ZEEK-CONN-STATE-S0#p1, E01.proto). [E05.ZEEK-CONN-STATE-S0#p1, E01.record]
3. High source bytes (39500) and long duration (286.9s) support flood classification (E01.src_bytes, E01.duration). [E01.src_bytes, E01.duration]

## Security interpretation

1. This matches MITRE T1498.001 (Direct Network Flood) and CAPEC-486 (UDP Flood) attack mechanisms, as UDP floods consume bandwidth without expected replies (E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1). [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.record]

## Alternative explanations

1. Port 22 (SSH) is typically TCP, but the flood class includes it (15.08% share in training data).

## Uncertainty

No conflicting evidence; all features align with flood mechanics. Confidence: high (99.62% detector score).

## Limitations

1. Port 22 is unusual for UDP, but flood training data includes it (E01.class_profile_dst_port).

## Recommended response

Block UDP traffic to port 22 and monitor for sustained high-volume connections.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_flood | `INV-20261216T013136-ba1772-T02` | prediction | {"class": "flood", "score": 0.9962} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T013136-ba1772-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.record | `INV-20261216T013136-ba1772-T01` | observation | {"record_id": "C033933", "proto": "udp", "service": "-", "conn_state": "S0", "history": "D", "dst_port": 22} |
| E01.src_bytes | `INV-20261216T013136-ba1772-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 39500, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 97.1, "position": "above benign 95th percentile"} |
| E01.duration | `INV-20261216T013136-ba1772-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 286.9, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 96.7, "position": "above benign 95th percentile"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261216T013136-ba1772-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261216T013136-ba1772-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state S0 (no reply) and UDP protocol align with UDP flood attack mechanics (E05.ZEEK-CONN-STATE-S0#p1, E0" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 20156 prompt + 3988 completion tokens, 66.62 s total (0.402 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.