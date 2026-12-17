# Incident report: case C158097

- Investigation ID: `INV-20261214T203803-d80587` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high score for brute-force attack prediction (1.0) and is within the benign 5-95% range for most features, suggesting potential malicious behavior but not definitive evidence of an attack. [E02.prediction]
2. The connection state is 'SF', which is common in benign flows, but the detector's prediction for brute-force attack is not strongly supported by the security knowledge retrieved for the 'web' class. [E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state]
3. The service is 'ftp', which is commonly targeted in brute-force attacks, and the `dst_port=21` and `src_bytes=26` are typical in brute-force attempts. [E01.benign_share_service, E01.class_profile_dst_port]

## Security interpretation

1. The observed traffic may be a brute-force attack attempt targeting the 'ftp' service on port 21, but the evidence is insufficient to confirm an attack due to conflicting detector predictions and benign reference ranges. [E07.ATTACK-T1110.001#p1, E07.ATTACK-T1110#p1, E02.prediction, E01.class_profile_proto]
2. The connection state 'SF' is typical in benign flows, which may conflict with the attack classification, indicating the need for further analysis to determine the true nature of the traffic. [E05.ZEEK-CONN-STATE-SF#p1, E01.benign_share_conn_state]

## Alternative explanations

1. The traffic could be a legitimate benign flow with a high score for brute-force attack prediction due to the high number of packets and bytes sent, but the evidence is insufficient to confirm this.
2. The traffic could be a legitimate benign flow with a high score for brute-force attack prediction due to the high number of packets and bytes sent, but the evidence is insufficient to confirm this.

## Uncertainty

The evidence is conflicting, and the detector's prediction for brute-force attack lacks clear justification against the benign reference. Human review is required to determine the true nature of the traffic and resolve the conflict between the detector's prediction and the benign reference ranges.

## Limitations

1. The evidence is insufficient to confirm an attack due to conflicting detector predictions and benign reference ranges.
2. The connection state 'SF' is common in benign flows, which may conflict with the attack classification.

## Recommended response

Human review is required to resolve the conflict between the detector's prediction and the benign reference ranges, and to determine the true nature of the traffic.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261214T203803-d80587-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 1.0, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.class_profile_proto | `INV-20261214T203803-d80587-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261214T203803-d80587-T01` | class_profile | {"field": "service", "observed": "ftp", "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0, "web": 0.0}} |
| E01.class_profile_conn_state | `INV-20261214T203803-d80587-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.benign_share_service | `INV-20261214T203803-d80587-T01` | benign_comparison | {"field": "service", "observed": "ftp", "share_of_benign_reference_flows": 0.0} |
| E01.class_profile_dst_port | `INV-20261214T203803-d80587-T01` | class_profile | {"field": "dst_port", "observed": 21, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0011, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22 |
| E07.ATTACK-T1110.001#p1 | `INV-20261214T203803-d80587-T07` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E07.ATTACK-T1110#p1 | `INV-20261214T203803-d80587-T07` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T203803-d80587-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.benign_share_conn_state | `INV-20261214T203803-d80587-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The service is 'ftp', which is commonly targeted in brute-force attacks, and the `dst_port=21` and `src_bytes=26` are ty" (N_numbers)
  - Unsupported: "The observed traffic may be a brute-force attack attempt targeting the 'ftp' service on port 21, but the evidence is ins" (N_numbers)

## Resource use

8 LLM calls, 7 tool calls, 31352 prompt + 1482 completion tokens, 38.05 s total (0.823 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.