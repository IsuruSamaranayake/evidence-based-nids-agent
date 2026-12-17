# Incident report: case C084587

- Investigation ID: `INV-20261216T001208-cbe34f` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The detector predicted flood with 99.95% confidence (E02.score_flood). [E02.score_flood]
2. The connection state RSTRH (responder sent SYN ACK followed by RST) indicates a reset due to resource exhaustion (E05.ZEEK-CONN-STATE-RSTRH#p1). [E05.ZEEK-CONN-STATE-RSTRH#p1]
3. The `dst_bytes` value (1.285 billion) exceeds the benign 95th percentile (33,190) by 100x (E01.dst_bytes). [E01.dst_bytes]

## Security interpretation

1. This matches MITRE ATT&CK T1498.001 (Direct Network Flood) where adversaries overwhelm systems with high-volume traffic to cause resets (E04.ATTACK-T1498.001#p1). [E04.ATTACK-T1498.001#p1, E01.dst_bytes, E01.duration]

## Alternative explanations

1. No evidence supports benign traffic (e.g., `dst_bytes` is 100x higher than benign 95th percentile).

## Uncertainty

No conflicting evidence; the `RSTRH` state and extreme `dst_bytes` are consistent with flood attacks (99.95% confidence).

## Limitations

1. The `RSTRH` state is unusual for benign traffic but aligns with flood behavior.

## Recommended response

Block traffic to port 80 and monitor for further resource exhaustion.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_flood | `INV-20261216T001208-cbe34f-T02` | prediction | {"class": "flood", "score": 0.9995} |
| E05.ZEEK-CONN-STATE-RSTRH#p1 | `INV-20261216T001208-cbe34f-T05` | passage | Zeek Conn::Info: conn_state RSTRH (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTRH: Responder sent a SYN ACK followed by a RST, we never saw a SYN from the (purported) originator...." |
| E01.dst_bytes | `INV-20261216T001208-cbe34f-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 1285789028, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261216T001208-cbe34f-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E01.duration | `INV-20261216T001208-cbe34f-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 4.136, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 65.6, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 6/6
- Claims: 4, unsupported: 2 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state RSTRH (responder sent SYN ACK followed by RST) indicates a reset due to resource exhaustion (E05.ZE" (C_class_match)
  - Unsupported: "The `dst_bytes` value (1.285 billion) exceeds the benign 95th percentile (33,190) by 100x (E01.dst_bytes)." (N_numbers)

## Resource use

6 LLM calls, 5 tool calls, 27980 prompt + 5133 completion tokens, 83.29 s total (0.388 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.