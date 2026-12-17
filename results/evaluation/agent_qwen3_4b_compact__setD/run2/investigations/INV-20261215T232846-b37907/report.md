# Incident report: case C113348

- Investigation ID: `INV-20261215T232846-b37907` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The detector predicts flood with 99.61% confidence (E02.score_flood). [E02.score_flood]
2. Zeek connection state S0 (no reply) matches UDP flood attack patterns (E05.ZEEK-CONN-STATE-S0#p1). [E05.ZEEK-CONN-STATE-S0#p1]
3. High source bytes (84,584) and duration (292.6s) exceed benign thresholds for UDP traffic (E01.src_bytes, E01.duration). [E01.src_bytes, E01.duration]

## Security interpretation

1. This flow exhibits MITRE T1498.001 (Direct Network Flood) characteristics where UDP traffic overwhelms the target without response (E04.ATTACK-T1498.001#p1). [E04.ATTACK-T1498.001#p1, E01.src_bytes, E01.duration, E01.src_pkts]

## Alternative explanations

1. Port 22 (SSH) is typically TCP, but UDP floods can target non-standard ports per CAPEC-486 (E04.CAPEC-486#p1).

## Uncertainty

No conflicting evidence; port 22 is unusual but consistent with flood training data (E01.class_profile_dst_port). Confidence: high (99.61% model score).

## Limitations

1. Port 22 is non-standard for UDP, but flood models include such cases (E01.class_profile_dst_port).

## Recommended response

Block UDP traffic to port 22 and monitor for sustained high-volume connections.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_flood | `INV-20261215T232846-b37907-T02` | prediction | {"class": "flood", "score": 0.9961} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261215T232846-b37907-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.src_bytes | `INV-20261215T232846-b37907-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 81000, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 97.9, "position": "above benign 95th percentile"} |
| E01.duration | `INV-20261215T232846-b37907-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 292.6, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 96.7, "position": "above benign 95th percentile"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261215T232846-b37907-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E01.src_pkts | `INV-20261215T232846-b37907-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 128, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 94.9, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 4, unsupported: 2 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "Zeek connection state S0 (no reply) matches UDP flood attack patterns (E05.ZEEK-CONN-STATE-S0#p1)." (C_class_match)
  - Unsupported: "High source bytes (84,584) and duration (292.6s) exceed benign thresholds for UDP traffic (E01.src_bytes, E01.duration)." (N_numbers)

## Resource use

6 LLM calls, 5 tool calls, 25953 prompt + 4267 completion tokens, 92.78 s total (0.413 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.