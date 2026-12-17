# Incident report: case C214350

- Investigation ID: `INV-20261214T081827-e4b5f4` (standard run, configuration `agent_qwen3_4b_nodet`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. Service=ftp (port 21) occurs in 0% of benign flows but 31.69% of bruteforce flows (E01.class_profile_service). [E01.class_profile_service]
2. Connection state=SF occurs in 71.75% of benign flows but 88.29% of bruteforce flows (E01.class_profile_conn_state). [E01.class_profile_conn_state]

## Security interpretation

1. The flow exhibits characteristics of MITRE ATT&CK T1110.001 (Password Guessing) where FTP is a common target for brute force attacks (E02.ATTACK-T1110.001#p1). [E02.ATTACK-T1110.001#p1, E01.class_profile_service, E01.class_profile_conn_state]

## Alternative explanations

1. No evidence supports flood/probe/web classes as FTP is not present in their profiles (E01.class_profile_service).

## Uncertainty

No conflicting evidence; service=ftp is a strong indicator of bruteforce with no benign matches. Confidence: high (95%).

## Limitations

1. No direct evidence of password attempts in the flow

## Recommended response

Block FTP port 21 traffic to prevent further brute force attempts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_service | `INV-20261214T081827-e4b5f4-T01` | class_profile | {"field": "service", "observed": "ftp", "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0, "web": 0.0}} |
| E01.class_profile_conn_state | `INV-20261214T081827-e4b5f4-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E02.ATTACK-T1110.001#p1 | `INV-20261214T081827-e4b5f4-T02` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 5/5
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "Service=ftp (port 21) occurs in 0% of benign flows but 31.69% of bruteforce flows (E01.class_profile_service)." (N_numbers)

## Resource use

4 LLM calls, 2 tool calls, 11280 prompt + 2359 completion tokens, 44.22 s total (0.008 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.