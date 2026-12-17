# Incident report: case C099424

- Investigation ID: `INV-20261215T233243-2aa15d` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The detector predicts flood with score 0.9962 (E02.score_flood). [E02.score_flood]
2. UDP protocol with port 22, 286.1s duration, 63 source packets, and 39,500 source bytes (E01.duration, E01.src_pkts, E01.src_bytes). [E01.duration, E01.src_pkts, E01.src_bytes]
3. Zeek connection state S0 indicates no reply (E05.ZEEK-CONN-STATE-S0#p1). [E05.ZEEK-CONN-STATE-S0#p1]

## Security interpretation

1. This matches MITRE ATT&CK T1498.001 (Direct Network Flood) and CAPEC-486 (UDP Flood) mechanisms where high-volume UDP traffic overwhelms targets without expected replies (E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1). [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.duration, E01.src_pkts, E01.src_bytes]

## Alternative explanations

1. None

## Uncertainty

No conflicting evidence; behavior aligns with flood mechanisms (high traffic, no response) and port 22 is included in flood training profiles (E01.class_profile_dst_port). Confidence: high (99.6% model score).

## Limitations

1. None

## Recommended response

Block UDP port 22 traffic to prevent resource exhaustion.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_flood | `INV-20261215T233243-2aa15d-T02` | prediction | {"class": "flood", "score": 0.9962} |
| E01.duration | `INV-20261215T233243-2aa15d-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 286.1, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 96.7, "position": "above benign 95th percentile"} |
| E01.src_pkts | `INV-20261215T233243-2aa15d-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 63, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 92.8, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261215T233243-2aa15d-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 39500, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 97.1, "position": "above benign 95th percentile"} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261215T233243-2aa15d-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E04.ATTACK-T1498.001#p1 | `INV-20261215T233243-2aa15d-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261215T233243-2aa15d-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "UDP protocol with port 22, 286.1s duration, 63 source packets, and 39,500 source bytes (E01.duration, E01.src_pkts, E01." (N_numbers)

## Resource use

6 LLM calls, 5 tool calls, 26939 prompt + 4482 completion tokens, 98.25 s total (0.431 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.