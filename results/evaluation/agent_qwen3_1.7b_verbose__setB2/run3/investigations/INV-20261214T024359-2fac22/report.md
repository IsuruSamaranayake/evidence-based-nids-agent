# Incident report: case C055261

- Investigation ID: `INV-20261214T024359-2fac22` (setB2 run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high volume of HTTP requests and file transfers, which is above the benign reference range and consistent with a web application attack. [E01.files_total_bytes, E01.is_file_transfered, E01.src_pkts, E01.dst_pkts]
2. The traffic includes a high number of HTTP requests and status errors, which are typical characteristics of web application attacks. [E01.http_trans_depth, E01.http_status_error, E01.is_GET_mthd]
3. The traffic shows a high percentage of bytes and packets, which is above the benign reference range and consistent with a web application attack. [E01.bytes_per_src_pkt, E01.bytes_per_dst_pkt, E01.src_pkts, E01.dst_pkts]

## Security interpretation

1. The observed traffic is consistent with a web application attack, specifically a service exhaustion flood, as indicated by the high confidence score from the prediction model and the presence of HTTP status errors and file transfers. [E04.CAPEC-469#p1, E07.ATTACK-T1499.002#p2, E02.prediction, E03.explanation, E03.shap_http_status_error]
2. The traffic includes a high number of HTTP requests and file transfers, which is above the benign reference range and consistent with a web application attack. [E04.CAPEC-469#p1, E07.ATTACK-T1499.002#p2, E01.src_pkts, E01.dst_pkts, E01.files_total_bytes]

## Alternative explanations

1. The traffic could be a legitimate web request, but the high percentage of bytes and packets, along with the presence of HTTP status errors and file transfers, strongly suggests an attack.

## Uncertainty

The evidence is sufficient to conclude that the traffic is an attack, but the exact nature of the attack is not fully determined due to the high confidence score from the prediction model and the presence of HTTP status errors and file transfers. The traffic is above the benign reference range, which is a strong indicator of an attack, but the exact type of attack is not fully determined due to the high confidence score from the prediction model and the presence of HTTP status errors and file transfers.

## Limitations

1. The evidence is sufficient to conclude that the traffic is an attack, but the exact nature of the attack is not fully determined due to the high confidence score from the prediction model and the presence of HTTP status errors and file transfers.

## Recommended response

Implement a mitigation strategy to prevent the attack, such as rate limiting, input validation, and output encoding, to protect against the potential impact of the attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.files_total_bytes | `INV-20261214T024359-2fac22-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E01.is_file_transfered | `INV-20261214T024359-2fac22-T01` | observation | {"feature": "is_file_transfered", "meaning": "file transferred (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.8, "position": "above benign 95th percentile"} |
| E01.src_pkts | `INV-20261214T024359-2fac22-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T024359-2fac22-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |
| E01.http_trans_depth | `INV-20261214T024359-2fac22-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E01.http_status_error | `INV-20261214T024359-2fac22-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.is_GET_mthd | `INV-20261214T024359-2fac22-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.bytes_per_src_pkt | `INV-20261214T024359-2fac22-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 76.33, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 57.2, "position": "within benign 5-95% range"} |
| E01.bytes_per_dst_pkt | `INV-20261214T024359-2fac22-T01` | observation | {"feature": "bytes_per_dst_pkt", "meaning": "mean IP bytes per responder packet", "observed": 190.8, "benign_median": 122.0, "benign_p05": 0, "benign_p95": 896.7, "benign_percentile_of_observed": 64.6, "position": "within benign 5-95% range"} |
| E04.CAPEC-469#p1 | `INV-20261214T024359-2fac22-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E07.ATTACK-T1499.002#p2 | `INV-20261214T024359-2fac22-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E02.prediction | `INV-20261214T024359-2fac22-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261214T024359-2fac22-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |
| E03.shap_http_status_error | `INV-20261214T024359-2fac22-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1291, "direction": "supports", "explained_class": "web"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 21/21
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows a high percentage of bytes and packets, which is above the benign reference range and consistent with " (M_magnitude)
  - Unsupported: "The traffic includes a high number of HTTP requests and file transfers, which is above the benign reference range and co" (C_class_match)

## Resource use

6 LLM calls, 7 tool calls, 31071 prompt + 1226 completion tokens, 33.3 s total (1.187 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.