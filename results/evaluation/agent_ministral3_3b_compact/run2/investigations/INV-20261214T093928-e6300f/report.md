# Incident report: case C041792

- Investigation ID: `INV-20261214T093928-e6300f` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol on port 3478, which is commonly associated with VoIP/STUN services but also targeted in brute-force attacks on services like RTP or SIP. [E01.record, E01.class_profile_dst_port]
2. The connection state is 'SF' (established and terminated normally), which aligns with repeated connection attempts often observed in brute-force probing. [E01.record, E05.ZEEK-CONN-STATE-SF#p1]
3. The SHAP analysis indicates that features like `hist_resp_d` and low packet/byte ratios (e.g., `dst_bytes=64`, `bytes_per_dst_pkt=60`) are slightly more common in brute-force flows than benign ones. [E03.shap_hist_resp_d, E03.shap_bytes_per_dst_pkt, E03.shap_dst_bytes]

## Security interpretation

1. The observed traffic could be indicative of a brute-force attack targeting a service running on port 3478, such as a VoIP or STUN service, based on MITRE ATT&CK T1110 (Brute Force). [E04.ATTACK-T1110#p1, E01.class_profile_dst_port]
2. However, the low packet/byte counts (2 packets, 80 bytes total) fall within benign ranges for UDP traffic on this port, and the absence of HTTP activity suggests this is not web-based brute-forcing. [E04.ATTACK-T1110.001#p2, E01.src_pkts, E01.dst_pkts, E01.src_bytes]

## Alternative explanations

1. The traffic could also be a benign UDP connection to a VoIP/STUN service, given the port and protocol usage.
2. The connection may represent a legitimate probe or diagnostic query rather than an attack.

## Uncertainty

The assessment is uncertain due to conflicting evidence: while the connection state and SHAP features slightly favor brute-force, the low packet/byte counts and benign protocol usage do not definitively confirm an attack. Additional context (e.g., temporal patterns, correlation with other flows) would improve confidence.

## Limitations

1. The detector’s prediction margin (0.0308) is small, and the observed traffic fits benign profiles for UDP/3478.
2. Lack of repeated failed attempts or high failure rates in this single connection limits confidence in a brute-force classification.

## Recommended response

Further investigation is recommended, including correlation with other flows or temporal analysis to determine if this is part of a larger attack pattern. If this is a single benign probe, no action is required. If part of a larger pattern, escalate for further review.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T093928-e6300f-T01` | observation | {"record_id": "C041792", "proto": "udp", "service": "-", "conn_state": "SF", "history": "Dd", "dst_port": 3478} |
| E01.class_profile_dst_port | `INV-20261214T093928-e6300f-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T093928-e6300f-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E03.shap_hist_resp_d | `INV-20261214T093928-e6300f-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0342, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261214T093928-e6300f-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 60.0, "contribution": 0.0303, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_dst_bytes | `INV-20261214T093928-e6300f-T03` | explanation | {"feature": "dst_bytes", "value": 64, "contribution": 0.0204, "direction": "supports", "explained_class": "bruteforce"} |
| E04.ATTACK-T1110#p1 | `INV-20261214T093928-e6300f-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E04.ATTACK-T1110.001#p2 | `INV-20261214T093928-e6300f-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Guessing passwords can be a risky option because it could cause numerous authentication failures and account lockouts, depending on the organization's login failure policies...." |
| E01.src_pkts | `INV-20261214T093928-e6300f-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T093928-e6300f-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T093928-e6300f-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 80, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 46.0, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is 'SF' (established and terminated normally), which aligns with repeated connection attempts often" (C_class_match)
  - Unsupported: "However, the low packet/byte counts (2 packets, 80 bytes total) fall within benign ranges for UDP traffic on this port, " (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15281 prompt + 1377 completion tokens, 34.21 s total (0.654 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.