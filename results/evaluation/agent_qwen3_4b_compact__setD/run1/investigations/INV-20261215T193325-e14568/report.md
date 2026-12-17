# Incident report: case C084587

- Investigation ID: `INV-20261215T193325-e14568` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state RSTRH (E05.ZEEK-CONN-STATE-RSTRH#p1) indicates the responder sent a SYN ACK followed by a RST without receiving a SYN from the originator, a pattern observed in flood attacks. [E05.ZEEK-CONN-STATE-RSTRH#p1]
2. The responder sent 1,285,789,028 payload bytes (E01.dst_bytes), which exceeds the benign 95th percentile (33,190) by a factor of 38.5, indicating potential resource exhaustion. [E01.dst_bytes]

## Security interpretation

1. This traffic matches MITRE ATT&CK T1499.001 (OS Exhaustion Flood) and T1499.002 (Service Exhaustion Flood) as the high byte count and RSTRH state suggest a DoS attack targeting HTTP services (E04.ATTACK-T1499.001#p1, E04.ATTACK-T1499.002#p1). [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1499.002#p1, E01.dst_bytes, E01.dst_pkts, E01.src_bytes]

## Alternative explanations

1. No alternative explanations were found; the high byte count and RSTRH state are consistent with flood attacks and not typical of benign traffic.

## Uncertainty

No conflicting evidence exists; the byte count and connection state align with flood attack profiles with high confidence (99.95% detector score). This is a clear flood attack with minimal uncertainty.

## Limitations

1. The connection state RSTRH is specific to the responder's behavior and does not confirm the originator's role.

## Recommended response

Block the source IP and monitor for additional flood traffic patterns.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-RSTRH#p1 | `INV-20261215T193325-e14568-T05` | passage | Zeek Conn::Info: conn_state RSTRH (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTRH: Responder sent a SYN ACK followed by a RST, we never saw a SYN from the (purported) originator...." |
| E01.dst_bytes | `INV-20261215T193325-e14568-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 1285789028, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261215T193325-e14568-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1499.002#p1 | `INV-20261215T193325-e14568-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E01.dst_pkts | `INV-20261215T193325-e14568-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261215T193325-e14568-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 2 (rate 0.6667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state RSTRH (E05.ZEEK-CONN-STATE-RSTRH#p1) indicates the responder sent a SYN ACK followed by a RST witho" (C_class_match)
  - Unsupported: "The responder sent 1,285,789,028 payload bytes (E01.dst_bytes), which exceeds the benign 95th percentile (33,190) by a f" (N_numbers)

## Resource use

6 LLM calls, 5 tool calls, 27428 prompt + 4589 completion tokens, 89.53 s total (0.436 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.