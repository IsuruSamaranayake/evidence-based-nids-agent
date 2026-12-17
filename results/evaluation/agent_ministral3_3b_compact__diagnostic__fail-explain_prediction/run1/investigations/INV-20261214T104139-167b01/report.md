# Incident report: case C214350

- Investigation ID: `INV-20261214T104139-167b01` (diagnostic run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **incomplete** (required evidence unavailable: ['explain_prediction'])

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection state 'SF' indicates a single, established TCP connection typical of a failed login attempt or a short credential-guessing session. [E01.record, E05.ZEEK-CONN-STATE-SF#p1]
2. The low payload bytes (23/76) and short duration (3.47 seconds) suggest rapid, possibly repeated interactions, though not sufficient to confirm a full brute-force campaign. [E01.src_bytes, E01.dst_bytes, E01.duration]
3. The service 'ftp' on port 21 is rare in benign flows (0% share) and aligns with common brute-force targets, though this alone does not confirm malicious intent. [E01.class_profile_service, E01.class_profile_dst_port]

## Security interpretation

1. The observed traffic could represent a single failed FTP login attempt, which is a common precursor to brute-force attacks (MITRE ATT&CK T1110). [E04.ATTACK-T1110#p1, E01.class_profile_service, E01.class_profile_dst_port]
2. The detector’s prediction of 'bruteforce' (score 1.0) likely relies on the assumption of repeated authentication failures, which are not explicitly observed in this single connection. [E04.ATTACK-T1110.001#p1, E04.ATTACK-T1110#p1, E02.prediction]

## Alternative explanations

1. The connection could also represent a benign FTP session (e.g., file transfer initiation) or a legitimate credential check, especially given the benign percentile ranges for duration and packet counts.
2. The detector’s mechanism for classifying brute-force may not account for single, isolated failed attempts, leading to over-prediction.

## Uncertainty

The evidence is borderline and conflicts with the detector’s assumption of repeated credential guessing. Missing required evidence (e.g., authentication failure logs, repeated connection attempts) prevents a definitive classification. The assessment is **low confidence** due to reliance on a single connection and the detector’s potential oversimplification of brute-force detection criteria.

## Limitations

1. UNAVAILABLE REQUIRED EVIDENCE: explain_prediction

## Recommended response

Conduct further investigation to confirm if this is part of a larger brute-force campaign or a benign activity. Review authentication logs for repeated failed attempts or additional connections from the same source.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T104139-167b01-T01` | observation | {"record_id": "C214350", "proto": "tcp", "service": "ftp", "conn_state": "SF", "history": "ShAdDaFf", "dst_port": 21} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T104139-167b01-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.src_bytes | `INV-20261214T104139-167b01-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 23, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 12.0, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T104139-167b01-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 76, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 31.2, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261214T104139-167b01-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 3.47, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 61.1, "position": "within benign 5-95% range"} |
| E01.class_profile_service | `INV-20261214T104139-167b01-T01` | class_profile | {"field": "service", "observed": "ftp", "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0, "web": 0.0}} |
| E01.class_profile_dst_port | `INV-20261214T104139-167b01-T01` | class_profile | {"field": "dst_port", "observed": 21, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0011, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22 |
| E04.ATTACK-T1110#p1 | `INV-20261214T104139-167b01-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E04.ATTACK-T1110.001#p1 | `INV-20261214T104139-167b01-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E02.prediction | `INV-20261214T104139-167b01-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 1.0, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': False, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state 'SF' indicates a single, established TCP connection typical of a failed login attempt or a short cr" (C_class_match)
  - Unsupported: "The low payload bytes (23/76) and short duration (3.47 seconds) suggest rapid, possibly repeated interactions, though no" (M_magnitude)

## Resource use

7 LLM calls, 6 tool calls, 22612 prompt + 1594 completion tokens, 40.3 s total (0.038 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.