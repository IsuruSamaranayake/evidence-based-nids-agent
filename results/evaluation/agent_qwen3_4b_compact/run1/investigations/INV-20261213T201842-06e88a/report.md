# Incident report: case C090209

- Investigation ID: `INV-20261213T201842-06e88a` (standard run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **incomplete** (required evidence unavailable: ['explain_prediction', 'retrieve_security_knowledge'])

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection state 'SF' occurs in 71.75% of benign flows but 88.29% of bruteforce flows (E01.class_profile_conn_state). [E01.class_profile_conn_state]
2. The connection duration is 0.000358 seconds, below the 5th percentile of benign flows (E01.duration). [E01.duration]

## Security interpretation

1. The extremely short connection duration (0.000358s) is atypical for benign traffic, which has a median duration of 0.2791s (E01.duration). [E01.duration]

## Alternative explanations

1. The short connection duration could be due to a high-speed network interface or a very fast application layer protocol (e.g., WebSocket) that completes quickly.

## Uncertainty

The connection duration is significantly below benign thresholds, but the detector's low confidence (0.3972) and the absence of explain_prediction evidence prevent a definitive conclusion (E02.prediction).

## Limitations

1. The explain_prediction tool was not called (UNAVAILABLE REQUIRED EVIDENCE).

## Recommended response

Further investigation is required to determine if the short connection duration is a sign of an attack or normal behavior.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_conn_state | `INV-20261213T201842-06e88a-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.duration | `INV-20261213T201842-06e88a-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000358, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 3.8, "position": "below benign 5th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': False, 'retrieve_security_knowledge': False}
- Evidence references resolved: 3/3
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The extremely short connection duration (0.000358s) is atypical for benign traffic, which has a median duration of 0.279" (K_knowledge)

## Resource use

5 LLM calls, 2 tool calls, 19336 prompt + 4441 completion tokens, 87.91 s total (0.035 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.