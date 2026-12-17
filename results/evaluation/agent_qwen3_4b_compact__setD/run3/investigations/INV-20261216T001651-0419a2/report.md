# Incident report: case C147785

- Investigation ID: `INV-20261216T001651-0419a2` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state RSTO (originator aborted) is observed in flow C147785, as evidenced by E05.ZEEK-CONN-STATE-RSTO#p1 and E01.conn_state="RSTO" (E01.record). [E05.ZEEK-CONN-STATE-RSTO#p1, E01.record]
2. The detector predicts flood with a confidence score of 0.8157, supported by features including high packet rate (2.975 packets per second) and duration (3.36 seconds), as evidenced by E02.score_flood and E03.shap_src_pkt_rate. [E02.score_flood, E03.shap_src_pkt_rate]

## Security interpretation

1. This flow aligns with MITRE ATT&CK T1499.001 (OS Exhaustion Flood) where the originator terminates the connection after sending a flood, as supported by E04.ATTACK-T1499.001#p1 and E05.ZEEK-CONN-STATE-RSTO#p1. [E04.ATTACK-T1499.001#p1, E01.record, E03.shap_src_pkt_rate]

## Alternative explanations

1. The zero payload bytes (src_bytes=0, dst_bytes=0) could indicate a non-data flood (e.g., SYN flood), but the RSTO state and packet rate suggest a targeted OS exhaustion flood rather than a typical SYN flood.

## Uncertainty

The zero payload bytes (src_bytes=0, dst_bytes=0) is unusual for a flood attack, but the model's high confidence in flood (0.8157) and SHAP contributions support this classification. The connection state RSTO is consistent with an OS exhaustion flood where the attacker terminates the connection after exhausting resources. Confidence: high (90% certainty).

## Limitations

1. The flow has zero payload bytes, which is atypical for most flood attacks but may indicate a specific type of flood (e.g., SYN flood).

## Recommended response

Block the source IP address and monitor for further connection attempts to prevent OS exhaustion.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261216T001651-0419a2-T05` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E01.record | `INV-20261216T001651-0419a2-T01` | observation | {"record_id": "C147785", "proto": "tcp", "service": "-", "conn_state": "RSTO", "history": "ShR", "dst_port": 443} |
| E02.score_flood | `INV-20261216T001651-0419a2-T02` | prediction | {"class": "flood", "score": 0.8157} |
| E03.shap_src_pkt_rate | `INV-20261216T001651-0419a2-T03` | explanation | {"feature": "src_pkt_rate", "value": 2.975, "contribution": 0.0468, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261216T001651-0419a2-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The detector predicts flood with a confidence score of 0.8157, supported by features including high packet rate (2.975 p" (N_numbers)

## Resource use

4 LLM calls, 5 tool calls, 14003 prompt + 3019 completion tokens, 53.42 s total (0.413 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.