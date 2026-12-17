# Incident report: case C027668

- Investigation ID: `INV-20261215T235557-f08094` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **incomplete** (required evidence unavailable: ['retrieve_security_knowledge'])

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection state 'SF' (established) with a duration of 817.7 seconds is observed in E01.conn_state and E01.duration, which is significantly longer than the benign median of 0.2791 seconds and exceeds the benign 95th percentile for duration (225.4 seconds). [E01.duration, E01.record]
2. The detector predicts benign with a score of 0.693 (E02.prediction) but the duration is an outlier that could indicate a prolonged connection, as seen in E01.duration and E01.class_profile_duration. [E02.prediction, E01.duration]

## Security interpretation

1. The long duration may indicate a legitimate process (e.g., a slow network transfer) or an attack such as a slowloris, but the detector's low confidence (0.693) and the absence of HTTP errors (E01.http_status_error) suggest benign activity. [E03.shap_duration, E01.http_status_error, E02.prediction]

## Alternative explanations

1. The long duration could be due to a legitimate process (e.g., a slow network transfer) or an attack such as a slowloris.

## Uncertainty

The duration is an outlier but the detector's prediction of benign with a score of 0.693 (E02.prediction) and the absence of HTTP errors (E01.http_status_error) suggest benign activity. However, the long duration (817.7 seconds) is significantly longer than the benign median (0.2791 seconds) and exceeds the benign 95th percentile (225.4 seconds), which could indicate a prolonged connection. The uncertainty is high due to the lack of additional evidence such as HTTP traffic or other attack indicators. The decision is insufficient_evidence because the tool never succeeded in retrieving security knowledge (UNAVAILABLE REQUIRED EVIDENCE).

## Limitations

1. The tool never succeeded in retrieving security knowledge (UNAVAILABLE REQUIRED EVIDENCE).

## Recommended response

Monitor the connection for further activity and check for HTTP traffic to confirm if the long duration is benign or part of an attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261215T235557-f08094-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 817.7, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 98.6, "position": "above benign 95th percentile"} |
| E01.record | `INV-20261215T235557-f08094-T01` | observation | {"record_id": "C027668", "proto": "tcp", "service": "-", "conn_state": "SF", "history": "DadAFTfR", "dst_port": 443} |
| E02.prediction | `INV-20261215T235557-f08094-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "benign", "predicted_score": 0.693, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_duration | `INV-20261215T235557-f08094-T03` | explanation | {"feature": "duration", "value": 817.7, "contribution": 0.0273, "direction": "supports", "explained_class": "benign"} |
| E01.http_status_error | `INV-20261215T235557-f08094-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': False}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The long duration may indicate a legitimate process (e.g., a slow network transfer) or an attack such as a slowloris, bu" (K_knowledge, M_magnitude)

## Resource use

5 LLM calls, 3 tool calls, 19799 prompt + 4413 completion tokens, 93.6 s total (0.445 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.