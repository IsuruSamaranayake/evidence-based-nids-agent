# Incident report: case C040035

- Investigation ID: `INV-20261214T092058-b171ab` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection duration (0.000374 seconds) is significantly below the benign median (0.2791 seconds), placing it in the 4.2th percentile of benign flows (E01.duration). [E01.duration]
2. The high packet rate (24,020 packets per second) exceeds the benign 95th percentile (E01.src_pkt_rate), though this alone does not confirm malicious intent without additional context. [E01.src_pkt_rate]

## Security interpretation

1. The connection state 'SF' (established and terminated) is common in benign flows, including web traffic, and does not inherently indicate brute-force activity (E05.ZEEK-CONN-STATE-SF#p1). [E05.ZEEK-CONN-STATE-SF#p1, E01.class_profile_conn_state]
2. While the detector’s SHAP analysis highlights features like `hist_resp_d` and packet/byte ratios that may suggest iterative interactions, these patterns are not exclusive to brute-force attacks and could reflect benign web activity (E03.shap_hist_resp_d, E03.shap_bytes_per_src_pkt). [E04.ATTACK-T1110#p1, E04.ATTACK-T1110.001#p2, E03.shap_hist_resp_d, E03.shap_bytes_per_src_pkt]

## Alternative explanations

1. The traffic could represent a benign high-throughput web interaction (e.g., a large file transfer or rapid API calls) rather than an attack.
2. The connection’s short duration and unspecified service (service='-') make it difficult to rule out benign activity, especially given the port 8080’s prevalence in web traffic (E01.class_profile_dst_port).

## Uncertainty

The assessment is uncertain due to conflicting evidence: high packet rates suggest potential activity, but the connection’s short duration, benign percentile for packet/byte counts, and lack of repeated authentication attempts (e.g., HTTP GETs with credential variations) undermine a brute-force classification. The detector’s prediction relies on features that do not definitively align with MITRE ATT&CK T1110 (brute-force) mechanisms (E02.prediction, E03.explanation). Additional context or human review is recommended to resolve ambiguity.

## Limitations

1. Lack of HTTP method details (e.g., `is_GET_mthd = 0`) prevents confirmation of repeated credential guessing attempts.
2. The benign percentile for `src_bytes` (65.3%) and `dst_bytes` (40.3%) suggests the connection is within expected ranges for benign flows, despite the high packet rate.

## Recommended response

Monitor the connection for repeated interactions or authentication failures. If no further activity is observed, classify as benign; otherwise, investigate further for potential credential guessing or high-throughput benign traffic.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261214T092058-b171ab-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000374, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 4.2, "position": "below benign 5th percentile"} |
| E01.src_pkt_rate | `INV-20261214T092058-b171ab-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 24020.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T092058-b171ab-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.class_profile_conn_state | `INV-20261214T092058-b171ab-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E04.ATTACK-T1110#p1 | `INV-20261214T092058-b171ab-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E04.ATTACK-T1110.001#p2 | `INV-20261214T092058-b171ab-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Guessing passwords can be a risky option because it could cause numerous authentication failures and account lockouts, depending on the organization's login failure policies...." |
| E03.shap_hist_resp_d | `INV-20261214T092058-b171ab-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0313, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_bytes_per_src_pkt | `INV-20261214T092058-b171ab-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 79.09, "contribution": 0.0286, "direction": "supports", "explained_class": "bruteforce"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 4, unsupported: 2 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection duration (0.000374 seconds) is significantly below the benign median (0.2791 seconds), placing it in the " (M_magnitude)
  - Unsupported: "The connection state 'SF' (established and terminated) is common in benign flows, including web traffic, and does not in" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 15439 prompt + 1372 completion tokens, 34.49 s total (0.675 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.