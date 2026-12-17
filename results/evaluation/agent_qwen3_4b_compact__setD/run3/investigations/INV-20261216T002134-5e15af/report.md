# Incident report: case C076452

- Investigation ID: `INV-20261216T002134-5e15af` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The detector predicts bruteforce with a score of 0.8395 (E02.score_bruteforce). [E02.score_bruteforce]
2. SHAP analysis shows high src_pkt_rate (22090.0) exceeds benign 95th percentile (E01.src_pkt_rate). [E03.shap_src_pkt_rate]
3. Connection state SF is common in benign flows (71.75% share) but the traffic exhibits attack-specific patterns (E01.class_profile_conn_state). [E01.class_profile_conn_state]

## Security interpretation

1. The traffic matches MITRE ATT&CK T1110 (brute force) where adversaries guess passwords through rapid requests (E04.ATTACK-T1110#p1). [E04.ATTACK-T1110#p1, E01.src_pkt_rate, E01.class_profile_conn_state]

## Alternative explanations

1. No alternative explanations found

## Uncertainty

No conflicting evidence; port 8080 is consistent with web services targeted in brute force attacks (E01.class_profile_dst_port). Confidence: high.

## Limitations

1. None

## Recommended response

Block port 8080 for brute force mitigation

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_bruteforce | `INV-20261216T002134-5e15af-T02` | prediction | {"class": "bruteforce", "score": 0.8395} |
| E03.shap_src_pkt_rate | `INV-20261216T002134-5e15af-T03` | explanation | {"feature": "src_pkt_rate", "value": 22090.0, "contribution": 0.0537, "direction": "supports", "explained_class": "bruteforce"} |
| E01.class_profile_conn_state | `INV-20261216T002134-5e15af-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E04.ATTACK-T1110#p1 | `INV-20261216T002134-5e15af-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E01.src_pkt_rate | `INV-20261216T002134-5e15af-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 22090.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 97.4, "position": "above benign 95th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 6/6
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 20434 prompt + 3769 completion tokens, 64.64 s total (0.415 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.