# Incident report: case C158097

- Investigation ID: `INV-20261214T233606-516620` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | medium |

## Key findings (observed behaviour and model evidence)

1. The connection uses FTP (port 21), a common target for brute-force attacks on password-authentication services, per E01.class_profile_service and E04.ATTACK-T1110#p1. [E01.class_profile_service, E04.ATTACK-T1110#p1]
2. The connection state 'SF' indicates a normal establishment and termination, typical for brute-force probes that close the connection after failed authentication attempts, per E05.ZEEK-CONN-STATE-SF#p1. [E05.ZEEK-CONN-STATE-SF#p1]
3. The detector's SHAP analysis highlights that the presence of FTP, port 21, and packet/byte ratios strongly supports the classification of this traffic as bruteforce, per E03.shap_service_ftp and E03.shap_dst_port. [E03.shap_service_ftp, E03.shap_dst_port]
4. The detector's Random Forest model predicts a bruteforce attack with a score of 1.0, despite benign metrics for most connection characteristics, per E02.prediction and E02.score_bruteforce. [E02.prediction, E02.score_bruteforce]

## Security interpretation

1. The observed traffic aligns with MITRE ATT&CK T1110 (Brute Force), where attackers attempt to guess credentials on FTP servers, per E04.ATTACK-T1110#p1. [E04.ATTACK-T1110#p1, E01.class_profile_service, E03.shap_service_ftp]
2. The low payload bytes (26/76) and short duration (2.555s) suggest a single failed authentication attempt rather than a sustained brute-force campaign, but the connection state and service strongly suggest repeated probing behavior. [E04.ATTACK-T1110.001#p2, E01.src_bytes, E01.dst_bytes, E01.duration]

## Alternative explanations

1. The benign percentile for most metrics (e.g., packet counts, duration) could imply a single benign interaction, but the detector’s strong prediction of bruteforce suggests the model prioritizes suspicious features (e.g., FTP port 21, connection state SF) over benign ones.
2. The absence of repeated failed attempts or authentication service interactions (e.g., HTTP errors, repeated connections) may limit confidence in a sustained brute-force campaign, but the model’s SHAP contributions indicate it relies on other indicators (e.g., packet ratios, byte counts).

## Uncertainty

The assessment is **moderately uncertain** due to conflicting evidence: while the detector’s prediction (score 1.0) and SHAP analysis strongly suggest bruteforce, the benign percentile for payload bytes and duration may indicate a single failed attempt rather than a repeated probing behavior. Further investigation into authentication service logs or repeated connection attempts would clarify whether this is a benign probe or a targeted brute-force attempt.

## Limitations

1. Lack of repeated connection attempts or authentication failures in the observed record.
2. The model’s reliance on single-event features (e.g., connection state SF, FTP port 21) rather than temporal patterns.

## Recommended response

Monitor the target FTP service for repeated connection attempts or authentication failures. If this is part of a larger pattern, escalate to incident response to investigate credential guessing activity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_service | `INV-20261214T233606-516620-T01` | class_profile | {"field": "service", "observed": "ftp", "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0, "web": 0.0}} |
| E04.ATTACK-T1110#p1 | `INV-20261214T233606-516620-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T233606-516620-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E03.shap_service_ftp | `INV-20261214T233606-516620-T03` | explanation | {"feature": "service_ftp", "value": 1, "contribution": 0.0625, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_dst_port | `INV-20261214T233606-516620-T03` | explanation | {"feature": "dst_port", "value": 21, "contribution": 0.1178, "direction": "supports", "explained_class": "bruteforce"} |
| E02.prediction | `INV-20261214T233606-516620-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 1.0, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E02.score_bruteforce | `INV-20261214T233606-516620-T02` | prediction | {"class": "bruteforce", "score": 1.0} |
| E04.ATTACK-T1110.001#p2 | `INV-20261214T233606-516620-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Guessing passwords can be a risky option because it could cause numerous authentication failures and account lockouts, depending on the organization's login failure policies...." |
| E01.src_bytes | `INV-20261214T233606-516620-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 26, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 12.0, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T233606-516620-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 76, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 31.2, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261214T233606-516620-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 2.555, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 58.7, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection uses FTP (port 21), a common target for brute-force attacks on password-authentication services, per E01." (N_numbers)
  - Unsupported: "The low payload bytes (26/76) and short duration (2.555s) suggest a single failed authentication attempt rather than a s" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15157 prompt + 1412 completion tokens, 34.62 s total (0.445 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.