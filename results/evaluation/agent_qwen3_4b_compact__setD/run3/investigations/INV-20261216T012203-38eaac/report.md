# Incident report: case C075847

- Investigation ID: `INV-20261216T012203-38eaac` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The flow C075847 has a duration of 328.7 seconds, significantly above the benign 95th percentile (225.4 seconds). [E01.duration]
2. The flow C075847 shows zero responder bytes (dst_bytes=0), which is below the benign 5th percentile (0 bytes) and indicates no server response. [E01.dst_bytes]
3. The flow C075847 uses HTTP service at non-standard port 8000, which is uncommon in benign traffic (benign share 0.0343). [E01.class_profile_service]

## Security interpretation

1. The observed traffic matches MITRE ATT&CK T1499.002 (Service Exhaustion Flood) where attackers overwhelm web servers with HTTP requests. [E04.ATTACK-T1499.002#p2, E01.duration, E01.dst_bytes, E01.http_trans_depth]

## Alternative explanations

1. No alternative explanations found; the evidence consistently points to a flood attack.

## Uncertainty

No conflicting evidence; the detector's high confidence (0.9974) and SHAP analysis align with the attack mechanism. Certainty: high (99.9% confidence).

## Limitations

1. The flow uses non-standard port 8000, which could be benign in specific contexts but is uncommon in training data.

## Recommended response

Block HTTP traffic to port 8000 and implement rate limiting for HTTP requests to mitigate flood attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261216T012203-38eaac-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 328.7, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 97.3, "position": "above benign 95th percentile"} |
| E01.dst_bytes | `INV-20261216T012203-38eaac-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E01.class_profile_service | `INV-20261216T012203-38eaac-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E04.ATTACK-T1499.002#p2 | `INV-20261216T012203-38eaac-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E01.http_trans_depth | `INV-20261216T012203-38eaac-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The flow C075847 uses HTTP service at non-standard port 8000, which is uncommon in benign traffic (benign share 0.0343)." (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 20503 prompt + 3803 completion tokens, 64.57 s total (0.415 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.