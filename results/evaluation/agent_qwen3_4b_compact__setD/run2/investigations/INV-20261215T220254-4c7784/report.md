# Incident report: case C076452

- Investigation ID: `INV-20261215T220254-4c7784` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The flow C076452 exhibits a high source packet rate of 22090.0 packets per second, which is above the benign 95th percentile (1182.0) and supports the bruteforce class (E02.score_bruteforce). [E01.src_pkt_rate, E02.score_bruteforce]
2. The flow has a short duration of 0.000494 seconds, which falls within the benign 5-95% range but is consistent with rapid brute force attempts (E01.duration). [E01.duration]

## Security interpretation

1. The observed high packet rate aligns with MITRE ATT&CK T1110.001 (Password Guessing) where adversaries iteratively guess passwords, and the connection state SF (normal establishment) indicates a legitimate connection that could be part of a brute force attack (E04.ATTACK-T1110.001#p1, E05.ZEEK-CONN- [E04.ATTACK-T1110.001#p1, E01.src_pkt_rate, E01.duration, E01.class_profile_proto]

## Alternative explanations

1. The absence of HTTP errors (http_status_error=0) suggests the service may not be rejecting attempts, but the high packet rate still indicates potential brute force activity.

## Uncertainty

The flow shows no HTTP errors (http_status_error=0), which contradicts typical brute force behavior where failed attempts cause errors. However, the high packet rate and connection state SF are consistent with a legitimate brute force attempt on a service like port 8080 (E01.class_profile_dst_port). Confidence is high due to the detector's strong prediction (0.8395) and SHAP contributions (E03.shap_src_pkt_rate).

## Limitations

1. The flow does not show HTTP errors, which is atypical for brute force attacks.

## Recommended response

Block port 8080 for brute force attempts and implement rate limiting on the source IP.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkt_rate | `INV-20261215T220254-4c7784-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 22090.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 97.4, "position": "above benign 95th percentile"} |
| E02.score_bruteforce | `INV-20261215T220254-4c7784-T02` | prediction | {"class": "bruteforce", "score": 0.8395} |
| E01.duration | `INV-20261215T220254-4c7784-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000494, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 5.6, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1110.001#p1 | `INV-20261215T220254-4c7784-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E01.class_profile_proto | `INV-20261215T220254-4c7784-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 5 tool calls, 26583 prompt + 4507 completion tokens, 96.76 s total (0.431 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.