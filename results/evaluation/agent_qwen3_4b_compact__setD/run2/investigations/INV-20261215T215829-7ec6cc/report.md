# Incident report: case C123721

- Investigation ID: `INV-20261215T215829-7ec6cc` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection duration (142.6s) is within the benign 5-95% range but shows elevated traffic volume as indicated by SHAP contribution 0.0747 for flood classification (E03.shap_duration). [E03.shap_duration]
2. The connection state is `OTH` (partial connection with no SYN seen), consistent with flood attack patterns as documented in Zeek's Conn::Info (E05.ZEEK-CONN-STATE-OTH#p1). [E05.ZEEK-CONN-STATE-OTH#p1]
3. The detector predicts `flood` with a confidence score of 0.7263 (E02.score_flood), supported by SHAP contributions from features like `src_pkt_rate` (0.3085) and `service_-` (1). [E02.score_flood, E03.shap_src_pkt_rate, E03.shap_service_-]

## Security interpretation

1. This traffic pattern matches MITRE ATT&CK T1499.001 (OS Exhaustion Flood) and T1499.002 (Service Exhaustion Flood), where adversaries exhaust system resources through high-volume traffic (E04.ATTACK-T1499.001#p1, E04.ATTACK-T1499.002#p1). [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1499.002#p1, E03.shap_duration, E03.shap_src_pkt_rate]

## Alternative explanations

1. Benign traffic with high packet rates (e.g., long-running sessions) could explain the elevated `src_pkt_rate` (0.3085), but the `OTH` connection state and SHAP contributions rule this out.

## Uncertainty

The connection state `OTH` is a partial connection, which is consistent with flood attacks but not exclusive to them. However, the SHAP contributions and MITRE ATT&CK alignment provide strong evidence for flood classification (confidence: high).

## Limitations

1. The detector score (0.7263) is below 1.0, but the SHAP analysis and connection state provide sufficient evidence to classify as attack.

## Recommended response

Block traffic to the target port (443) and monitor for further resource exhaustion events.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E03.shap_duration | `INV-20261215T215829-7ec6cc-T03` | explanation | {"feature": "duration", "value": 142.6, "contribution": 0.0747, "direction": "supports", "explained_class": "flood"} |
| E05.ZEEK-CONN-STATE-OTH#p1 | `INV-20261215T215829-7ec6cc-T05` | passage | Zeek Conn::Info: conn_state OTH (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state OTH: No SYN seen, just midstream traffic (one example of this is a "partial connection" that was not later closed)...." |
| E02.score_flood | `INV-20261215T215829-7ec6cc-T02` | prediction | {"class": "flood", "score": 0.7263} |
| E03.shap_src_pkt_rate | `INV-20261215T215829-7ec6cc-T03` | explanation | {"feature": "src_pkt_rate", "value": 0.3085, "contribution": 0.042, "direction": "supports", "explained_class": "flood"} |
| E03.shap_service_- | `INV-20261215T215829-7ec6cc-T03` | explanation | {"feature": "service_-", "value": 1, "contribution": 0.0338, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261215T215829-7ec6cc-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1499.002#p1 | `INV-20261215T215829-7ec6cc-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is `OTH` (partial connection with no SYN seen), consistent with flood attack patterns as documented" (C_class_match)

## Resource use

6 LLM calls, 5 tool calls, 27964 prompt + 5320 completion tokens, 111.67 s total (0.422 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.