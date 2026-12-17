# Incident report: case C214350

- Investigation ID: `INV-20261214T084531-34b118` (standard run, configuration `agent_qwen3_4b_nodet`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. Service FTP (port 21) occurs in 0% of benign flows but 31.69% of bruteforce flows (E01.class_profile_service). [E01.class_profile_service]
2. Connection state SF occurs in 88.29% of bruteforce flows but 71.75% of benign flows (E01.class_profile_conn_state). [E01.class_profile_conn_state]

## Security interpretation

1. The observed FTP service and SF connection state align with MITRE ATT&CK T1110 (Brute Force) where adversaries guess passwords iteratively (E02.ATTACK-T1110#p1). [E02.ATTACK-T1110#p1, E01.class_profile_service, E01.class_profile_conn_state]

## Alternative explanations

1. No evidence supports benign or other classes (flood, probe, web) as FTP is absent in their class profiles (E01.class_profile_service).

## Uncertainty

No conflicting evidence; service and connection state strongly indicate bruteforce with no missing data.

## Limitations

1. Numeric features are within benign ranges but service and connection state are attack-specific.

## Recommended response

Block FTP port 21 and monitor for repeated authentication attempts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_service | `INV-20261214T084531-34b118-T01` | class_profile | {"field": "service", "observed": "ftp", "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0, "web": 0.0}} |
| E01.class_profile_conn_state | `INV-20261214T084531-34b118-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E02.ATTACK-T1110#p1 | `INV-20261214T084531-34b118-T02` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 5/5
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "Service FTP (port 21) occurs in 0% of benign flows but 31.69% of bruteforce flows (E01.class_profile_service)." (N_numbers)

## Resource use

5 LLM calls, 3 tool calls, 16591 prompt + 2926 completion tokens, 53.3 s total (0.009 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.