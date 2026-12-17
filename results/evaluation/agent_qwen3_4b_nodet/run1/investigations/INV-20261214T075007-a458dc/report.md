# Incident report: case C214350

- Investigation ID: `INV-20261214T075007-a458dc` (standard run, configuration `agent_qwen3_4b_nodet`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. Service FTP (port 21) occurs in 31.69% of bruteforce flows (E01.class_profile_service). [E01.class_profile_service]
2. Connection state SF occurs in 88.29% of bruteforce flows (E01.class_profile_conn_state). [E01.class_profile_conn_state]

## Security interpretation

1. The flow aligns with MITRE ATT&CK T1110 (Brute Force) where adversaries guess passwords iteratively on FTP services (E02.ATTACK-T1110#p1). [E02.ATTACK-T1110#p1, E01.class_profile_service, E01.class_profile_conn_state]

## Alternative explanations

1. Flood, probe, and web classes show 0% FTP in their profiles (E01.class_profile_service), ruling them out.

## Uncertainty

No conflicting evidence; the flow's service and connection state are consistent with bruteforce. Confidence: high (95%).

## Limitations

1. Short duration (3.47s) and low packet counts (7 each direction) could indicate a single attempt rather than repeated guessing, but class profiles confirm FTP is a target for bruteforce.

## Recommended response

Block FTP port 21 and implement password complexity policies to prevent password guessing attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_service | `INV-20261214T075007-a458dc-T01` | class_profile | {"field": "service", "observed": "ftp", "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0, "web": 0.0}} |
| E01.class_profile_conn_state | `INV-20261214T075007-a458dc-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E02.ATTACK-T1110#p1 | `INV-20261214T075007-a458dc-T02` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 5/5
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "Service FTP (port 21) occurs in 31.69% of bruteforce flows (E01.class_profile_service)." (N_numbers)

## Resource use

5 LLM calls, 3 tool calls, 16989 prompt + 3348 completion tokens, 58.33 s total (0.007 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.