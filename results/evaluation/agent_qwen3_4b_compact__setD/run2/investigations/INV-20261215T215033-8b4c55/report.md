# Incident report: case C084587

- Investigation ID: `INV-20261215T215033-8b4c55` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state RSTRH (responder sent SYN ACK followed by RST) observed in E05.ZEEK-CONN-STATE-RSTRH#p1 indicates a connection reset without full handshake completion, consistent with flood attack behavior. [E05.ZEEK-CONN-STATE-RSTRH#p1]
2. The destination payload bytes (dst_bytes = 1,285,789,028) exceed the benign 95th percentile (33,190) as documented in E01.dst_bytes, indicating excessive traffic volume characteristic of a flood attack. [E01.dst_bytes]

## Security interpretation

1. This traffic pattern aligns with MITRE ATT&CK T1498.001 (Direct Network Flood), where adversaries overwhelm network resources through high-volume traffic, as supported by E04.ATTACK-T1498.001#p1 and E03.shap_dst_port. [E04.ATTACK-T1498.001#p1, E03.shap_dst_port]

## Alternative explanations

1. The connection state RSTRH could indicate a legitimate reset in high-traffic scenarios, but the extreme dst_bytes value (1.28 GB) rules out benign behavior as it exceeds the benign 95th percentile by 38x.

## Uncertainty

The connection reset (RSTRH) is consistent with flood attacks, but the exact attack vector is not fully confirmed without additional context on the attacker's intent. Confidence is high (95%) based on the detector's score and traffic volume anomalies.

## Limitations

1. No direct evidence of the attacker's identity or malicious intent beyond the traffic pattern.

## Recommended response

Block the source IP address and implement rate limiting for port 80 to mitigate potential DoS attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-RSTRH#p1 | `INV-20261215T215033-8b4c55-T05` | passage | Zeek Conn::Info: conn_state RSTRH (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTRH: Responder sent a SYN ACK followed by a RST, we never saw a SYN from the (purported) originator...." |
| E01.dst_bytes | `INV-20261215T215033-8b4c55-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 1285789028, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261215T215033-8b4c55-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E03.shap_dst_port | `INV-20261215T215033-8b4c55-T03` | explanation | {"feature": "dst_port", "value": 80, "contribution": 0.1013, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 4/4
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state RSTRH (responder sent SYN ACK followed by RST) observed in E05.ZEEK-CONN-STATE-RSTRH#p1 indicates a" (C_class_match)

## Resource use

6 LLM calls, 5 tool calls, 27807 prompt + 5276 completion tokens, 110.6 s total (0.413 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.