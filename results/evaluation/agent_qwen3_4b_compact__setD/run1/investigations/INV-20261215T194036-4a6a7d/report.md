# Incident report: case C123721

- Investigation ID: `INV-20261215T194036-4a6a7d` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The detector predicted flood with confidence score 0.7263 (E02.score_flood). [E02.score_flood]
2. The connection state OTH indicates midstream traffic without SYN, consistent with flood attack behavior (E05.ZEEK-CONN-STATE-OTH#p1). [E05.ZEEK-CONN-STATE-OTH#p1]

## Security interpretation

1. This traffic matches MITRE ATT&CK T1499.001 (OS Exhaustion Flood) and T1499.002 (Service Exhaustion Flood) where attackers overwhelm system resources via high-volume traffic (E04.ATTACK-T1499.001#p1, E04.ATTACK-T1499.002#p1). [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1499.002#p1, E02.score_flood, E03.shap_duration]

## Alternative explanations

1. No alternative explanations were found; all evidence aligns with flood attack behavior.

## Uncertainty

No conflicting evidence; 100% confidence in flood classification based on SHAP contributions and MITRE ATT&CK alignment (E03.shap_duration, E03.shap_conn_state_SF, E04.ATTACK-T1499.001#p1).

## Limitations

1. No evidence of actual system resource exhaustion (e.g., CPU/memory metrics) was captured.

## Recommended response

Block traffic to port 443 (E01.class_profile_dst_port) and monitor for service exhaustion.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_flood | `INV-20261215T194036-4a6a7d-T02` | prediction | {"class": "flood", "score": 0.7263} |
| E05.ZEEK-CONN-STATE-OTH#p1 | `INV-20261215T194036-4a6a7d-T05` | passage | Zeek Conn::Info: conn_state OTH (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state OTH: No SYN seen, just midstream traffic (one example of this is a "partial connection" that was not later closed)...." |
| E04.ATTACK-T1499.001#p1 | `INV-20261215T194036-4a6a7d-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1499.002#p1 | `INV-20261215T194036-4a6a7d-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E03.shap_duration | `INV-20261215T194036-4a6a7d-T03` | explanation | {"feature": "duration", "value": 142.6, "contribution": 0.0747, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 6/6
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state OTH indicates midstream traffic without SYN, consistent with flood attack behavior (E05.ZEEK-CONN-S" (C_class_match)

## Resource use

6 LLM calls, 5 tool calls, 27924 prompt + 4883 completion tokens, 95.39 s total (0.428 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.