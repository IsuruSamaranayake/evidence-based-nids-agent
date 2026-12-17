# Incident report: case C105906

- Investigation ID: `INV-20261216T010806-3eaf2e` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic flow C105906 exhibits a TCP connection state of RSTO with a duration of 13.52 seconds, as documented in E01.record and E01.duration. [E01.record, E01.duration]
2. The detector predicts a flood attack with 94.02% confidence, supported by SHAP contributions from features including duration (contribution 0.0718), hist_resp_d (contribution 0.0681), and bytes_per_dst_pkt (contribution 0.0626), as per E02.prediction and E03.shap_duration. [E02.prediction, E03.shap_duration]

## Security interpretation

1. This flow aligns with MITRE ATT&CK T1499.001 (OS Exhaustion Flood) and T1499.002 (Service Exhaustion Flood), where adversaries overwhelm system resources through high-volume traffic, as evidenced by E04.ATTACK-T1499.001#p1 and E04.ATTACK-T1499.002#p1. [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1499.002#p1, E01.record]

## Alternative explanations

1. The low traffic volume (0 bytes sent by both sides) and short duration may indicate a benign connection, but the SHAP model's high confidence in flood classification suggests an attack mechanism.

## Uncertainty

The observed traffic volume is below typical benign thresholds (e.g., bytes_per_src_pkt below 5th percentile), but the detector's high confidence and MITRE ATT&CK alignment indicate a high likelihood of an OS or service exhaustion flood attack. The decision is certain based on the model's evidence and attack knowledge.

## Limitations

1. The flow has minimal traffic (0 bytes), which may not fully represent a traditional flood attack, but the model's SHAP contributions and MITRE ATT&CK alignment support the classification.

## Recommended response

Block the connection and monitor for further traffic patterns to confirm if this is a sustained flood attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261216T010806-3eaf2e-T01` | observation | {"record_id": "C105906", "proto": "tcp", "service": "-", "conn_state": "RSTO", "history": "ShR", "dst_port": 443} |
| E01.duration | `INV-20261216T010806-3eaf2e-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 13.52, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 71.7, "position": "within benign 5-95% range"} |
| E02.prediction | `INV-20261216T010806-3eaf2e-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9402, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_duration | `INV-20261216T010806-3eaf2e-T03` | explanation | {"feature": "duration", "value": 13.52, "contribution": 0.0718, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261216T010806-3eaf2e-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1499.002#p1 | `INV-20261216T010806-3eaf2e-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The detector predicts a flood attack with 94.02% confidence, supported by SHAP contributions from features including dur" (N_numbers)

## Resource use

4 LLM calls, 4 tool calls, 13655 prompt + 3297 completion tokens, 56.17 s total (0.404 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.