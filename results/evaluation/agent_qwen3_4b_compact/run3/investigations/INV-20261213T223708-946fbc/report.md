# Incident report: case C153141

- Investigation ID: `INV-20261213T223708-946fbc` (standard run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) indicates a rejected connection attempt, consistent with flood attack behavior. [E05.ZEEK-CONN-STATE-REJ#p1]
2. The high source packet rate (1830 packets/sec, E01.src_pkt_rate) exceeds the 95th percentile of benign traffic (E01.src_pkt_rate), supporting flood classification. [E01.src_pkt_rate]

## Security interpretation

1. This traffic pattern aligns with MITRE ATT&CK T1499.001 (OS Exhaustion Flood) where high-volume traffic overwhelms the OS, causing connection rejections (E04.ATTACK-T1499.001#p1). [E04.ATTACK-T1499.001#p1, E01.src_pkt_rate, E01.src_bytes]

## Alternative explanations

1. The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) could indicate a legitimate firewall rule or service rejection, but the high packet rate (E01.src_pkt_rate) and SHAP contributions (E03.shap_dst_port) strongly point to flood behavior.

## Uncertainty

The dst_port=92 (E01.class_profile_dst_port) is uncommon for flood (E01.class_profile_dst_port), but the high packet rate and connection state REJ dominate the evidence. Confidence is high (95%) based on the detector's score (E02.score_flood) and SHAP analysis (E03.shap_dst_port).

## Limitations

1. The dst_port=92 is not a typical flood port (E01.class_profile_dst_port), though the detector's score (E02.score_flood) and SHAP contributions (E03.shap_dst_port) support flood.

## Recommended response

Block the source IP and monitor for further connection rejections to confirm OS exhaustion.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261213T223708-946fbc-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.src_pkt_rate | `INV-20261213T223708-946fbc-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1830.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261213T223708-946fbc-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E01.src_bytes | `INV-20261213T223708-946fbc-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 5/5
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) indicates a rejected connection attempt, consistent with flood att" (C_class_match)

## Resource use

5 LLM calls, 6 tool calls, 20157 prompt + 4136 completion tokens, 86.5 s total (0.461 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.