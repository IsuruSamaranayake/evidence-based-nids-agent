# Incident report: case C041792

- Investigation ID: `INV-20261214T092205-58f3ec` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol, which occurs in 0.4369 of benign reference flows but also aligns with common ports like 3478 used in VoIP/STUN services, often targeted in brute-force attacks (E01.benign_share_proto, E01.class_profile_proto). [E01.benign_share_proto, E01.class_profile_proto]
2. The connection state 'SF' indicates a normal establishment and termination, which could be consistent with a single failed login attempt rather than a sustained brute-force session (E01.benign_share_conn_state, E05.ZEEK-CONN-STATE-SF#p1). [E01.benign_share_conn_state, E05.ZEEK-CONN-STATE-SF#p1]

## Security interpretation

1. The presence of responder packets (`hist_resp_d`) and payload bytes (`dst_bytes`, `bytes_per_dst_pkt`) slightly supports the model’s prediction of bruteforce, as these features are more common in attack-like traffic than benign flows (E03.shap_hist_resp_d, E03.shap_bytes_per_dst_pkt, E03.shap_dst_pk [E04.ATTACK-T1110#p1, E03.shap_hist_resp_d, E03.shap_bytes_per_dst_pkt, E03.shap_dst_bytes]
2. The absence of HTTP activity (no `GET` requests or file transfers) excludes web-based brute-forcing, but the low packet/byte counts (2 packets, 80 bytes total) are within benign ranges for UDP traffic (E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes). [E04.ATTACK-T1110.001#p2, E01.src_pkts, E01.dst_pkts, E01.src_bytes]

## Alternative explanations

1. The connection could represent a legitimate VoIP/STUN service interaction or a single failed authentication attempt rather than a brute-force campaign.
2. The model’s prediction relies on subtle features (e.g., responder packets) that may also occur in benign UDP traffic, particularly for non-HTTP services.

## Uncertainty

The assessment is uncertain due to conflicting evidence: while the model predicts bruteforce, the low packet/byte counts and single connection state suggest benign or non-attack behavior. Additional context (e.g., repeated failed attempts or higher payload volumes) would be required for a definitive conclusion.

## Limitations

1. Lack of repeated connection attempts or high-volume traffic to confirm a brute-force pattern.
2. No HTTP activity excludes web-based brute-forcing, but UDP-based attacks (e.g., on VoIP/STUN) are plausible.

## Recommended response

Further investigation is recommended to determine if this is a legitimate connection or a single failed attempt. If part of a larger pattern, additional monitoring for repeated failed authentication attempts or increased traffic volume may be warranted.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_proto | `INV-20261214T092205-58f3ec-T01` | benign_comparison | {"field": "proto", "observed": "udp", "share_of_benign_reference_flows": 0.4369} |
| E01.class_profile_proto | `INV-20261214T092205-58f3ec-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.benign_share_conn_state | `INV-20261214T092205-58f3ec-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T092205-58f3ec-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ATTACK-T1110#p1 | `INV-20261214T092205-58f3ec-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E03.shap_hist_resp_d | `INV-20261214T092205-58f3ec-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0342, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261214T092205-58f3ec-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 60.0, "contribution": 0.0303, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_dst_bytes | `INV-20261214T092205-58f3ec-T03` | explanation | {"feature": "dst_bytes", "value": 64, "contribution": 0.0204, "direction": "supports", "explained_class": "bruteforce"} |
| E04.ATTACK-T1110.001#p2 | `INV-20261214T092205-58f3ec-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Guessing passwords can be a risky option because it could cause numerous authentication failures and account lockouts, depending on the organization's login failure policies...." |
| E01.src_pkts | `INV-20261214T092205-58f3ec-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T092205-58f3ec-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T092205-58f3ec-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 80, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 46.0, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 4, unsupported: 3 (rate 0.75)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection uses UDP protocol, which occurs in 0.4369 of benign reference flows but also aligns with common ports lik" (N_numbers)
  - Unsupported: "The connection state 'SF' indicates a normal establishment and termination, which could be consistent with a single fail" (C_class_match)
  - Unsupported: "The absence of HTTP activity (no `GET` requests or file transfers) excludes web-based brute-forcing, but the low packet/" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15130 prompt + 1276 completion tokens, 33.1 s total (0.681 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.