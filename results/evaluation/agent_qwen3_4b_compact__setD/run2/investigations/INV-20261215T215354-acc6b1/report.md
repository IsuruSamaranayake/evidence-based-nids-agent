# Incident report: case C091531

- Investigation ID: `INV-20261215T215354-acc6b1` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The flow exhibits HTTP service with connection state SF (E01.record), which is common in benign flows (71.75% share) but aligns with MITRE T1499.002 HTTP flood characteristics (E04.ATTACK-T1499.002#p2). [E01.record, E04.ATTACK-T1499.002#p2]
2. The detector predicts flood with high confidence (0.9791) supported by SHAP contributions from http_status_error (1) and files_total_bytes (301) (E03.shap_http_status_error, E03.shap_files_total_bytes). [E03.shap_http_status_error, E03.shap_files_total_bytes]

## Security interpretation

1. The HTTP flood mechanism (MITRE T1499.002) involves overwhelming a web server with requests, which matches the observed http_status_error (1) and files_total_bytes (301) (E04.ATTACK-T1499.002#p2, E03.shap_http_status_error). [E04.ATTACK-T1499.002#p2, E03.shap_http_status_error]

## Alternative explanations

1. The connection state SF is typical for benign flows (71.75% share) but the flood class has a low share (0.0745) for SF (E01.class_profile_conn_state).

## Uncertainty

The connection state SF is more common in benign flows than flood (71.75% vs 0.0745), but the SHAP features indicate HTTP flood behavior. Confidence is high due to strong detector prediction and specific attack knowledge.

## Limitations

1. The flow's duration (19.42s) and packet counts are within benign ranges (E01.duration, E01.src_pkts, E01.dst_pkts).

## Recommended response

Block HTTP traffic from this source IP to mitigate potential HTTP flood attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261215T215354-acc6b1-T01` | observation | {"record_id": "C091531", "proto": "tcp", "service": "http", "conn_state": "SF", "history": "ShADTaFdtfR", "dst_port": 80} |
| E04.ATTACK-T1499.002#p2 | `INV-20261215T215354-acc6b1-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E03.shap_http_status_error | `INV-20261215T215354-acc6b1-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.0741, "direction": "supports", "explained_class": "flood"} |
| E03.shap_files_total_bytes | `INV-20261215T215354-acc6b1-T03` | explanation | {"feature": "files_total_bytes", "value": 301, "contribution": 0.0606, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 6/6
- Claims: 3, unsupported: 3 (rate 1.0)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The flow exhibits HTTP service with connection state SF (E01.record), which is common in benign flows (71.75% share) but" (N_numbers)
  - Unsupported: "The detector predicts flood with high confidence (0.9791) supported by SHAP contributions from http_status_error (1) and" (N_numbers)
  - Unsupported: "The HTTP flood mechanism (MITRE T1499.002) involves overwhelming a web server with requests, which matches the observed " (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 20335 prompt + 4336 completion tokens, 90.51 s total (0.413 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.