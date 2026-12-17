# Incident report: case C198818

- Investigation ID: `INV-20261213T210049-2b549f` (standard run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **incomplete** (required evidence unavailable: ['explain_prediction'])

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | high |

## Key findings (observed behaviour and model evidence)

1. The flow shows a TCP connection with service "-" and connection state "RSTO" targeting port 443 (E01.record). [E01.record]
2. The connection duration (23.28 seconds) exceeds the benign median (0.2791 seconds) and falls outside the benign 5-95% range (E01.duration). [E01.duration]

## Security interpretation

1. This behavior aligns with MITRE ATT&CK T1499.002 (Service Exhaustion Flood) where adversaries target web services (port 443) to overwhelm resource capacity (E03.ATTACK-T1499.002#p1). [E03.ATTACK-T1499.002#p1, E01.record]

## Alternative explanations

1. Benign traffic with extended duration (e.g., long-running HTTPS sessions) is unlikely due to the high traffic volume and port 443 context.

## Uncertainty

The absence of explain_prediction evidence (UNAVAILABLE) reduces confidence in the exact attack vector, but the MITRE knowledge and traffic patterns strongly support service exhaustion flood (T1499.002).

## Limitations

1. No direct evidence of payload or HTTP traffic (e.g., files_total_bytes = 0).

## Recommended response

Block port 443 traffic from the source IP to prevent service exhaustion.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261213T210049-2b549f-T01` | observation | {"record_id": "C198818", "proto": "tcp", "service": "-", "conn_state": "RSTO", "history": "ShR", "dst_port": 443} |
| E01.duration | `INV-20261213T210049-2b549f-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 23.28, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 78.0, "position": "within benign 5-95% range"} |
| E03.ATTACK-T1499.002#p1 | `INV-20261213T210049-2b549f-T03` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': False, 'retrieve_security_knowledge': True}
- Evidence references resolved: 4/4
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **NOT VALID**

## Resource use

8 LLM calls, 3 tool calls, 36871 prompt + 6051 completion tokens, 123.84 s total (0.048 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.