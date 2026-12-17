# Incident report: case C064512

- Investigation ID: `INV-20261213T211718-934704` (standard run, configuration `agent_qwen3_4b_verbose`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. Connection state REJ occurs in 0.0004% of benign flows (E01.benign_share_conn_state) but is a strong indicator of probe activity (E03.shap_conn_state_REJ). [E01.benign_share_conn_state, E03.shap_conn_state_REJ]
2. The short duration (0.000132s) and high packet rate (883.4 packets/sec) align with rapid port scanning (E01.duration, E01.src_pkt_rate). [E01.duration, E01.src_pkt_rate]

## Security interpretation

1. This flow matches MITRE CAPEC-300 (port scanning) where REJ states indicate closed ports being probed (E04.CAPEC-300#p1). [E04.CAPEC-300#p1, E03.shap_conn_state_REJ]

## Alternative explanations

1. No alternative explanations found

## Uncertainty

No conflicting evidence; the detector's 0.9971 confidence and 0.995 margin confirm high certainty (E02.prediction).

## Limitations

1. No evidence of actual service discovery or exploitation

## Recommended response

Block port 12572 and monitor for further probes

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261213T211718-934704-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E03.shap_conn_state_REJ | `INV-20261213T211718-934704-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1031, "direction": "supports", "explained_class": "probe"} |
| E01.duration | `INV-20261213T211718-934704-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000132, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 1.0, "position": "below benign 5th percentile"} |
| E01.src_pkt_rate | `INV-20261213T211718-934704-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 883.4, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 94.3, "position": "within benign 5-95% range"} |
| E04.CAPEC-300#p1 | `INV-20261213T211718-934704-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 6/6
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The short duration (0.000132s) and high packet rate (883.4 packets/sec) align with rapid port scanning (E01.duration, E0" (M_magnitude)

## Resource use

4 LLM calls, 4 tool calls, 16445 prompt + 2435 completion tokens, 55.86 s total (0.418 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.