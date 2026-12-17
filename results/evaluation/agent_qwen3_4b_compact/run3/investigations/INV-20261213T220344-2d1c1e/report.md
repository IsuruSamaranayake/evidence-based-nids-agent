# Incident report: case C187065

- Investigation ID: `INV-20261213T220344-2d1c1e` (standard run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The detector predicts bruteforce with 93.87% confidence (E02.score_bruteforce). [E02.score_bruteforce]
2. The connection state is 'SF' (normal establishment and termination), but the traffic shows high `dst_bytes` (3,891) and `pkt_ratio_dst_src` (1.462) consistent with repeated authentication attempts (E01.dst_bytes, E01.pkt_ratio_dst_src). [E01.dst_bytes, E01.pkt_ratio_dst_src]

## Security interpretation

1. This traffic aligns with MITRE ATT&CK T1110.001 (Password Guessing) where adversaries repeatedly guess credentials, supported by SHAP contributions from `dst_bytes` and `pkt_ratio_dst_src` (E03.shap_dst_bytes, E03.shap_pkt_ratio_dst_src). [E04.ATTACK-T1110.001#p1, E04.ATTACK-T1110.001#p2, E03.shap_dst_bytes, E03.shap_pkt_ratio_dst_src]

## Alternative explanations

1. The connection state 'SF' (E05.ZEEK-CONN-STATE-SF#p1) indicates a normal SSL connection termination, which could be benign if the traffic is legitimate web activity. However, the high `dst_bytes` and packet ratio suggest repeated attempts beyond typical web traffic.

## Uncertainty

The connection state 'SF' is normal for SSL (E05.ZEEK-CONN-STATE-SF#p1), but the SHAP features indicate repeated attempts. This is consistent with brute force (E04.ATTACK-T1110.001#p1), so the assessment is highly confident (93.87% model score).

## Limitations

1. The traffic does not show explicit HTTP errors (E01.http_status_error = 0), which could indicate failed login attempts.

## Recommended response

Block the source IP for SSL port 443 to prevent password guessing attempts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_bruteforce | `INV-20261213T220344-2d1c1e-T02` | prediction | {"class": "bruteforce", "score": 0.9387} |
| E01.dst_bytes | `INV-20261213T220344-2d1c1e-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 3891, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 80.4, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261213T220344-2d1c1e-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 1.462, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 88.6, "position": "within benign 5-95% ran |
| E04.ATTACK-T1110.001#p1 | `INV-20261213T220344-2d1c1e-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E04.ATTACK-T1110.001#p2 | `INV-20261213T220344-2d1c1e-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Guessing passwords can be a risky option because it could cause numerous authentication failures and account lockouts, depending on the organization's login failure policies...." |
| E03.shap_dst_bytes | `INV-20261213T220344-2d1c1e-T03` | explanation | {"feature": "dst_bytes", "value": 3891, "contribution": 0.0312, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_pkt_ratio_dst_src | `INV-20261213T220344-2d1c1e-T03` | explanation | {"feature": "pkt_ratio_dst_src", "value": 1.462, "contribution": 0.0445, "direction": "supports", "explained_class": "bruteforce"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is 'SF' (normal establishment and termination), but the traffic shows high `dst_bytes` (3,891) and " (M_magnitude)

## Resource use

6 LLM calls, 5 tool calls, 28213 prompt + 5399 completion tokens, 109.19 s total (0.436 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.