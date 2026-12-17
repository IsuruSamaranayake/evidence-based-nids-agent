# Incident report: case C009927

- Investigation ID: `INV-20261216T103706-79f0e0` (setE run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits high confidence in the 'web' class prediction with a score of 0.9996, indicating a strong likelihood of a web-based attack. [E02.prediction]
2. The connection state is 'SF' (Established), and the traffic metrics (packet counts, bytes, and port) align with typical web traffic patterns. [E01.record, E05.ZEEK-CONN-STATE-SF#p1]
3. The HTTP status error and file transfer features are above the benign 95th percentile, suggesting potential malicious intent. [E01.http_status_error, E01.files_total_bytes]

## Security interpretation

1. The observed traffic aligns with a web-based attack, as evidenced by the high model confidence and the presence of HTTP status errors and file transfers above the benign 95th percentile. [E05.ZEEK-CONN-STATE-SF#p1, E05.ZEEK-CONN-STATE-REJ#p1, E01.http_status_error, E01.files_total_bytes]
2. The traffic metrics, while within the benign 5-95% range for most parameters, show deviations in HTTP status error and file transfer that may indicate an attack, though the model's prediction remains highly confident. [E05.ZEEK-CONN-STATE-SF#p1, E05.ZEEK-CONN-STATE-REJ#p1, E01.http_status_error, E01.files_total_bytes]

## Alternative explanations

1. The traffic could be a false positive, but the high model confidence and the deviation in HTTP status error and file transfer make this less likely.
2. The traffic could be a legitimate web request with some anomalous metrics, but the model's prediction remains highly confident.

## Uncertainty

The model's prediction is highly confident, but the presence of HTTP status errors and file transfers above the benign 95th percentile introduces uncertainty. However, the traffic metrics align with typical web traffic patterns, reducing the likelihood of a false positive. The decision is based on the model's high confidence and the observed behavior fitting the 'web' class profile, despite the anomalous metrics.

## Limitations

1. The evidence is sufficient to conclude the case is an attack, but the model's prediction is highly confident, and the anomalous metrics may not be definitive.
2. The traffic metrics, while within the benign 5-95% range for most parameters, show deviations in HTTP status error and file transfer that may indicate an attack, though the model's prediction remains highly confident.

## Recommended response

The case is classified as an attack, specifically a web-based attack, based on the high model confidence and the observed behavior fitting the 'web' class profile. The traffic metrics, while within the benign 5-95% range for most parameters, show deviations in HTTP status error and file transfer that may indicate an attack, though the model's prediction remains highly confident.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T103706-79f0e0-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.record | `INV-20261216T103706-79f0e0-T01` | observation | {"record_id": "C009927", "proto": "tcp", "service": "http", "conn_state": "SF", "history": "ShADTadtfF", "dst_port": 80} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T103706-79f0e0-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.http_status_error | `INV-20261216T103706-79f0e0-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261216T103706-79f0e0-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T103706-79f0e0-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 6 tool calls, 21307 prompt + 1201 completion tokens, 30.9 s total (1.199 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.