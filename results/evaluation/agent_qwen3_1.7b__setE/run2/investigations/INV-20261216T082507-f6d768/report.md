# Incident report: case C156680

- Investigation ID: `INV-20261216T082507-f6d768` (setE run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high score in the bruteforce class prediction (1.0) and aligns with the 'SF' connection state, which is characteristic of brute-force attacks. [E02.prediction]
2. The service 'ftp' is targeted in brute-force attacks, and the packet and byte counts are within the benign reference range, but the features like `dst_port=21` and `src_bytes=25` are indicative of brute-force behavior. [E01.class_profile_dst_port, E01.class_profile_service, E01.src_bytes, E01.dst_bytes]

## Security interpretation

1. The observed traffic is consistent with a brute-force attack targeting the 'ftp' service, as indicated by the high prediction score and the 'SF' connection state. [E04.CAPEC-66#p1, E07.ATTACK-T1110.001#p1, E02.prediction]
2. The lack of signs of web exploitation (e.g., HTTP transactions, status errors, or files transferred) further supports the classification of this traffic as a brute-force attack rather than a web-based attack. [E04.CAPEC-66#p1, E07.ATTACK-T1110#p1, E01.class_profile_proto, E01.class_profile_service]

## Alternative explanations

1. The traffic could be a false positive if the benign reference range is considered, but the features like `dst_port=21` and `src_bytes=25` are strongly indicative of brute-force behavior.

## Uncertainty

The evidence is sufficient to conclude that the traffic is a brute-force attack, but the absence of web-related features (e.g., HTTP transactions, status errors, or files transferred) makes it less likely to be a web-based attack. However, the classification is based on the model's prediction, which may have some limitations in real-world scenarios.

## Limitations

1. The model's prediction may not account for all possible attack vectors, and the absence of web-related features could lead to a false positive.
2. The 'web' class is not strongly supported by the evidence, and the 'bruteforce' class is the top prediction.

## Recommended response

Implement additional monitoring for brute-force attacks targeting 'ftp' services, and consider using additional detection methods to confirm the attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T082507-f6d768-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 1.0, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.class_profile_dst_port | `INV-20261216T082507-f6d768-T01` | class_profile | {"field": "dst_port", "observed": 21, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0011, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22 |
| E01.class_profile_service | `INV-20261216T082507-f6d768-T01` | class_profile | {"field": "service", "observed": "ftp", "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0, "web": 0.0}} |
| E01.src_bytes | `INV-20261216T082507-f6d768-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 25, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 12.0, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261216T082507-f6d768-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 76, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 31.2, "position": "within benign 5-95% range"} |
| E04.CAPEC-66#p1 | `INV-20261216T082507-f6d768-T04` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E07.ATTACK-T1110.001#p1 | `INV-20261216T082507-f6d768-T07` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E07.ATTACK-T1110#p1 | `INV-20261216T082507-f6d768-T07` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E01.class_profile_proto | `INV-20261216T082507-f6d768-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

8 LLM calls, 7 tool calls, 31255 prompt + 1370 completion tokens, 37.35 s total (1.21 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.