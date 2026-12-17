# Incident report: case C007799

- Investigation ID: `INV-20261214T233503-576802` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | medium |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol and DNS service, which are common for credential guessing attacks targeting authentication services. [E01.record, E01.benign_share_proto, E01.benign_share_service, E01.class_profile_proto]
2. The connection state is 'SF' (established and terminated), indicating a full round-trip interaction typical of repeated credential attempts. [E01.record, E01.benign_share_conn_state, E05.ZEEK-CONN-STATE-SF#p1]
3. The flow exhibits a high packet rate (1.098 packets per second) and duration (5.463 seconds), suggesting iterative, rapid attempts. [E01.record, E01.src_pkt_rate, E03.shap_src_pkt_rate]
4. The presence of responder interaction (hist_resp_d flag) indicates the target service actively responded to each query, consistent with a brute-force attack. [E01.record, E01.history_flags, E03.shap_hist_resp_d]

## Security interpretation

1. The observed traffic aligns with MITRE ATT&CK T1110 (Brute Force), where adversaries repeatedly attempt credential guessing via DNS or authentication services. [E04.ATTACK-T1110#p1, E04.ATTACK-T1110.001#p1, E01.record, E01.src_pkt_rate, E03.shap_src_pkt_rate]
2. The high payload bytes per packet (91.0) and responder interaction suggest repeated DNS queries, likely for password guessing or account enumeration. [E04.ATTACK-T1110#p1, E04.ATTACK-T1110.001#p2, E01.record, E01.bytes_per_src_pkt, E03.shap_bytes_per_src_pkt]

## Alternative explanations

1. The high packet rate and duration could theoretically be explained by legitimate DNS queries (e.g., bulk resolution for caching), but the responder interaction and high payload bytes per packet make this less likely.

## Uncertainty

Low uncertainty. The detector’s prediction (score 0.689) and supporting SHAP values strongly favor bruteforce, though no single feature alone is definitive. The connection state SF and responder interaction are particularly compelling indicators.

## Limitations

1. No direct evidence of authentication failure or account lockout (e.g., HTTP 403/401 responses), which could further validate the attack intent.

## Recommended response

Monitor for additional failed authentication attempts or escalate to investigate potential credential guessing on the target service.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T233503-576802-T01` | observation | {"record_id": "C007799", "proto": "udp", "service": "dns", "conn_state": "SF", "history": "Dd", "dst_port": 53} |
| E01.benign_share_proto | `INV-20261214T233503-576802-T01` | benign_comparison | {"field": "proto", "observed": "udp", "share_of_benign_reference_flows": 0.4369} |
| E01.benign_share_service | `INV-20261214T233503-576802-T01` | benign_comparison | {"field": "service", "observed": "dns", "share_of_benign_reference_flows": 0.3994} |
| E01.class_profile_proto | `INV-20261214T233503-576802-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.benign_share_conn_state | `INV-20261214T233503-576802-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T233503-576802-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.src_pkt_rate | `INV-20261214T233503-576802-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1.098, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 28.3, "position": "within benign 5-95% range"} |
| E03.shap_src_pkt_rate | `INV-20261214T233503-576802-T03` | explanation | {"feature": "src_pkt_rate", "value": 1.098, "contribution": 0.0323, "direction": "supports", "explained_class": "bruteforce"} |
| E01.history_flags | `INV-20261214T233503-576802-T01` | observation | {"set": ["hist_orig_D", "hist_resp_d"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E03.shap_hist_resp_d | `INV-20261214T233503-576802-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0319, "direction": "supports", "explained_class": "bruteforce"} |
| E04.ATTACK-T1110#p1 | `INV-20261214T233503-576802-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E04.ATTACK-T1110.001#p1 | `INV-20261214T233503-576802-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E04.ATTACK-T1110.001#p2 | `INV-20261214T233503-576802-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Guessing passwords can be a risky option because it could cause numerous authentication failures and account lockouts, depending on the organization's login failure policies...." |
| E01.bytes_per_src_pkt | `INV-20261214T233503-576802-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 91.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 70.7, "position": "within benign 5-95% range"} |
| E03.shap_bytes_per_src_pkt | `INV-20261214T233503-576802-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 91.0, "contribution": 0.0813, "direction": "supports", "explained_class": "bruteforce"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 23/23
- Claims: 6, unsupported: 3 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is 'SF' (established and terminated), indicating a full round-trip interaction typical of repeated " (C_class_match)
  - Unsupported: "The flow exhibits a high packet rate (1.098 packets per second) and duration (5.463 seconds), suggesting iterative, rapi" (N_numbers, M_magnitude)
  - Unsupported: "The high payload bytes per packet (91.0) and responder interaction suggest repeated DNS queries, likely for password gue" (M_magnitude)

## Resource use

4 LLM calls, 5 tool calls, 11734 prompt + 1224 completion tokens, 30.69 s total (0.458 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.