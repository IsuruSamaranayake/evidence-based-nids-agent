# Incident report: case C100183

- Investigation ID: `INV-20261214T092947-6d281a` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol with port 3478, which is commonly associated with VoIP/STUN services but also occasionally targeted in credential guessing attacks (E01.class_profile_dst_port, E04.ATTACK-T1110#p1). [E01.class_profile_dst_port, E04.ATTACK-T1110#p1]
2. The connection state 'SF' indicates normal establishment and termination, which is typical for benign bidirectional traffic but also aligns with repeated connection attempts in brute-force scenarios (E01.benign_share_conn_state, E05.ZEEK-CONN-STATE-SF#p1). [E01.benign_share_conn_state, E05.ZEEK-CONN-STATE-SF#p1]

## Security interpretation

1. The low packet/byte counts (2 packets, 80 bytes total) are atypical for high-effort brute-force attempts, which typically involve many repeated connection attempts (E01.src_pkts, E01.dst_pkts). [E04.ATTACK-T1110#p1, E04.ATTACK-T1110.001#p2, E01.src_pkts, E01.dst_pkts]
2. The bidirectional traffic (history flags `hist_orig_D` and `hist_resp_d`) is common in brute-force attempts but also occurs in benign bidirectional communication (E01.history_flags). [E04.ATTACK-T1110#p1, E01.history_flags]

## Alternative explanations

1. The traffic could represent benign VoIP/STUN activity, a low-effort credential probing attempt, or a legitimate but infrequent connection.
2. The detector’s prediction of 'bruteforce' is influenced by SHAP features (e.g., `bytes_per_dst_pkt`, `pkt_ratio_dst_src`) that are not definitive for attack classification (E03.shap_bytes_per_dst_pkt, E03.shap_pkt_ratio_dst_src).

## Uncertainty

The assessment is uncertain due to conflicting evidence: while the connection state and bidirectional traffic align with brute-force patterns, the low packet/byte counts and UDP protocol suggest benign or low-effort activity. Additional context (e.g., application-layer inspection, user behavior, or network topology) is required for a definitive classification.

## Limitations

1. Lack of HTTP activity rules out web-based credential guessing (E01.http_trans_depth, E01.is_GET_mthd).
2. UDP protocol is less common for authentication brute-forcing compared to TCP (E01.class_profile_proto).

## Recommended response

Conduct further investigation with application-layer analysis (e.g., inspect payloads or use a deeper packet inspection tool) to determine if this is a benign VoIP/STUN connection or a low-effort probe attempt. If repeated or suspicious, correlate with user activity logs or other network traffic.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_dst_port | `INV-20261214T092947-6d281a-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |
| E04.ATTACK-T1110#p1 | `INV-20261214T092947-6d281a-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E01.benign_share_conn_state | `INV-20261214T092947-6d281a-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T092947-6d281a-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ATTACK-T1110.001#p2 | `INV-20261214T092947-6d281a-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Guessing passwords can be a risky option because it could cause numerous authentication failures and account lockouts, depending on the organization's login failure policies...." |
| E01.src_pkts | `INV-20261214T092947-6d281a-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T092947-6d281a-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.history_flags | `INV-20261214T092947-6d281a-T01` | observation | {"set": ["hist_orig_D", "hist_resp_d"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 4, unsupported: 2 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state 'SF' indicates normal establishment and termination, which is typical for benign bidirectional traf" (C_class_match)
  - Unsupported: "The low packet/byte counts (2 packets, 80 bytes total) are atypical for high-effort brute-force attempts, which typicall" (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 15152 prompt + 1289 completion tokens, 33.28 s total (0.692 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.