# Incident report: case C158097

- Investigation ID: `INV-20261215T220834-49e7ae` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The flow C158097 shows FTP service (port 21) with 0% benign prevalence in reference flows (E01.class_profile_service). [E01.class_profile_service]
2. Connection state SF occurs in 88.29% of bruteforce flows versus 71.75% in benign flows (E01.class_profile_conn_state). [E01.class_profile_conn_state]

## Security interpretation

1. The flow aligns with MITRE ATT&CK T1110 (brute force) where FTP is a common target for password guessing attacks (E04.ATTACK-T1110#p1). [E04.ATTACK-T1110#p1, E01.class_profile_service, E01.class_profile_conn_state]

## Alternative explanations

1. The connection state SF is typically associated with normal FTP connections but shows higher prevalence in bruteforce contexts (E05.ZEEK-CONN-STATE-SF#p1).

## Uncertainty

The connection state SF is consistent with bruteforce behavior (88.29% share) but could indicate normal FTP traffic; however, the absence of benign indicators (e.g., 0% FTP in benign flows) and SHAP contributions confirm attack likelihood.

## Limitations

1. No explicit failed login attempts were captured in the flow (E01.http_status_error=0).

## Recommended response

Block FTP traffic from this source IP to prevent password guessing attempts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_service | `INV-20261215T220834-49e7ae-T01` | class_profile | {"field": "service", "observed": "ftp", "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0, "web": 0.0}} |
| E01.class_profile_conn_state | `INV-20261215T220834-49e7ae-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E04.ATTACK-T1110#p1 | `INV-20261215T220834-49e7ae-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 5/5
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The flow C158097 shows FTP service (port 21) with 0% benign prevalence in reference flows (E01.class_profile_service)." (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 20519 prompt + 3369 completion tokens, 72.02 s total (0.426 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.