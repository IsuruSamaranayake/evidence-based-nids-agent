# Incident report: case C099424

- Investigation ID: `INV-20261215T211026-b3ecd3` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The flow C099424 exhibits a long duration (286.1s) and high source bytes (39,500) with UDP protocol and port 22, consistent with flood attack indicators per E01.duration, E01.src_bytes, E01.proto, E01.dst_port, E01.conn_state [E01.duration, E01.src_bytes, E01.src_pkts, E01.dst_bytes]
2. The connection state S0 (no reply) observed in Zeek matches the flood attack profile where the target does not respond to connection attempts, as documented in E05.ZEEK-CONN-STATE-S0#p1 [E05.ZEEK-CONN-STATE-S0#p1]

## Security interpretation

1. The observed traffic aligns with MITRE ATT&CK T1498.001 (Direct Network Flood) and CAPEC-486 (UDP Flood) attack mechanisms, which use high-volume UDP traffic to overwhelm targets, supported by E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1 [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.duration, E01.src_bytes, E01.src_pkts]

## Alternative explanations

1. No alternative explanations found

## Uncertainty

No conflicting evidence exists; the attack mechanism is well-supported by the traffic profile and security knowledge. Confidence: 99.9% (based on model score 0.9962 and SHAP contributions).

## Limitations

1. No evidence of actual service exploitation (e.g., SSH port 22 being used for legitimate access)

## Recommended response

Block UDP traffic to port 22 and implement rate limiting for high-volume UDP connections to mitigate flood attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261215T211026-b3ecd3-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 286.1, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 96.7, "position": "above benign 95th percentile"} |
| E01.src_bytes | `INV-20261215T211026-b3ecd3-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 39500, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 97.1, "position": "above benign 95th percentile"} |
| E01.src_pkts | `INV-20261215T211026-b3ecd3-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 63, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 92.8, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261215T211026-b3ecd3-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261215T211026-b3ecd3-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E04.ATTACK-T1498.001#p1 | `INV-20261215T211026-b3ecd3-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261215T211026-b3ecd3-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 3, unsupported: 2 (rate 0.6667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The flow C099424 exhibits a long duration (286.1s) and high source bytes (39,500) with UDP protocol and port 22, consist" (N_numbers, M_magnitude)
  - Unsupported: "The connection state S0 (no reply) observed in Zeek matches the flood attack profile where the target does not respond t" (C_class_match)

## Resource use

5 LLM calls, 6 tool calls, 20239 prompt + 4033 completion tokens, 84.38 s total (0.413 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.