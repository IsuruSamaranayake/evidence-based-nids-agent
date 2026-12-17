# Incident report: case C100183

- Investigation ID: `INV-20261214T104220-84caa3` (diagnostic run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **incomplete** (required evidence unavailable: ['explain_prediction'])

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | medium |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol with port 3478, which is commonly associated with STUN (Session Traversal Utilities for NAT) used in VoIP and real-time applications. [E01.record, E01.class_profile_dst_port]
2. The connection state 'SF' indicates a normal, established, and terminated connection, typical for non-authentication traffic. [E01.record, E05.ZEEK-CONN-STATE-SF#p1]
3. The packet and byte metrics (src_pkts=2, dst_pkts=2, src_bytes=80, dst_bytes=64) are within benign percentiles for a single brief exchange. [E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes]

## Security interpretation

1. The absence of repeated authentication attempts or TCP-based interactions makes brute-force behavior unlikely, but insufficient evidence exists to definitively rule it out. [E04.ATTACK-T1110#p1, E04.ATTACK-T1110.001#p1, E01.src_pkts, E01.dst_pkts, E01.history_flags]

## Alternative explanations

1. The connection could represent a legitimate STUN exchange for VoIP or real-time communication.
2. The detector’s prediction of 'bruteforce' may be influenced by insufficient training data for UDP-only flows or misclassification due to the lack of server responses or repeated attempts.

## Uncertainty

The assessment is **highly uncertain** due to conflicting evidence and missing required explanations. The detector’s prediction of 'bruteforce' (score 0.5056) does not align with the observed traffic characteristics, but the **unavailable evidence** (`explain_prediction`) prevents a definitive conclusion. The lack of repeated authentication attempts or server responses contradicts typical brute-force behavior, but the absence of full contextual or behavioral evidence from the detector’s model leaves this ambiguous.

## Limitations

1. UNAVAILABLE REQUIRED EVIDENCE: explain_prediction
2. Insufficient contextual understanding of the application layer (e.g., VoIP vs. other UDP services)

## Recommended response

Request additional evidence or contextual data to clarify the connection’s purpose. If this is part of a VoIP infrastructure, no immediate action is required. If further investigation is needed, consider manual review or additional monitoring for repeated interactions with port 3478.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T104220-84caa3-T01` | observation | {"record_id": "C100183", "proto": "udp", "service": "-", "conn_state": "SF", "history": "Dd", "dst_port": 3478} |
| E01.class_profile_dst_port | `INV-20261214T104220-84caa3-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T104220-84caa3-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.src_pkts | `INV-20261214T104220-84caa3-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T104220-84caa3-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T104220-84caa3-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 80, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 46.0, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T104220-84caa3-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 64, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 27.2, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1110#p1 | `INV-20261214T104220-84caa3-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E04.ATTACK-T1110.001#p1 | `INV-20261214T104220-84caa3-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E01.history_flags | `INV-20261214T104220-84caa3-T01` | observation | {"set": ["hist_orig_D", "hist_resp_d"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': False, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **NOT VALID**

## Resource use

8 LLM calls, 6 tool calls, 26353 prompt + 2265 completion tokens, 48.44 s total (0.04 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.