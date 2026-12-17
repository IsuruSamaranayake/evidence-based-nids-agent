# Incident report: case C153141

- Investigation ID: `INV-20261213T223454-cfceab` (standard run, configuration `agent_qwen3_4b_verbose`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **incomplete** (required evidence unavailable: ['explain_prediction'])

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state is REJ (E01.conn_state) with a duration of 9.3e-05 seconds (E01.duration) and packet rate of 1830 packets per second (E01.src_pkt_rate). [E01.duration, E01.src_pkt_rate, E01.record]
2. The detector predicts flood with a score of 0.6542 (E02.score_flood) and margin over probe (0.3453) (E02.score_probe). [E02.score_flood, E02.score_probe]

## Security interpretation

1. This flow exhibits characteristics of a direct network flood (E03.ATTACK-T1498.001#p1) and OS/service exhaustion flood (E03.ATTACK-T1499.001#p1, E03.ATTACK-T1499.002#p1) due to high packet rate and REJ state. [E03.ATTACK-T1498.001#p1, E03.ATTACK-T1499.001#p1, E01.src_pkt_rate, E01.record]

## Alternative explanations

1. No alternative explanations found

## Uncertainty

Required evidence 'explain_prediction' is unavailable (E02.prediction), so the decision must be insufficient_evidence.

## Limitations

1. No SHAP explanation available (E02.prediction)

## Recommended response

Re-run analysis with explain_prediction to determine attack class.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261213T223454-cfceab-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 9.3e-05, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 0.8, "position": "below benign 5th percentile"} |
| E01.src_pkt_rate | `INV-20261213T223454-cfceab-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1830.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E01.record | `INV-20261213T223454-cfceab-T01` | observation | {"record_id": "C153141", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 92} |
| E02.score_flood | `INV-20261213T223454-cfceab-T02` | prediction | {"class": "flood", "score": 0.6542} |
| E02.score_probe | `INV-20261213T223454-cfceab-T02` | prediction | {"class": "probe", "score": 0.3453} |
| E03.ATTACK-T1498.001#p1 | `INV-20261213T223454-cfceab-T03` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E03.ATTACK-T1499.001#p1 | `INV-20261213T223454-cfceab-T03` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': False, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "This flow exhibits characteristics of a direct network flood (E03.ATTACK-T1498.001#p1) and OS/service exhaustion flood (" (K_knowledge)

## Resource use

8 LLM calls, 3 tool calls, 40604 prompt + 6288 completion tokens, 134.49 s total (0.039 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.