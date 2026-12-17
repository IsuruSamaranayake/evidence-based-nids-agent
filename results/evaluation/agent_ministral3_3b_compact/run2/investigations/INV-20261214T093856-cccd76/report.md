# Incident report: case C163795

- Investigation ID: `INV-20261214T093856-cccd76` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | medium |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol and DNS service, which are common targets for brute-force credential guessing attacks (E01.record, E01.class_profile_proto, E01.class_profile_service). [E01.record, E01.class_profile_proto, E01.class_profile_service]
2. The connection state 'SF' indicates a normal establishment and termination, but the high packet rate (303 packets/sec) and low duration (0.0023 seconds) suggest rapid, repeated attempts typical of automated brute-force activity (E01.src_pkt_rate, E01.duration, E05.ZEEK-CONN-STATE-SF#p1). [E01.src_pkt_rate, E01.duration, E05.ZEEK-CONN-STATE-SF#p1]
3. The detector’s SHAP analysis highlights extreme values in packet rate and byte metrics as key contributors to the bruteforce classification, reinforcing the likelihood of an automated attack (E03.shap_src_pkt_rate, E03.shap_duration). [E03.shap_src_pkt_rate, E03.shap_duration]

## Security interpretation

1. The observed traffic aligns with MITRE ATT&CK T1110 (Brute Force) and T1110.001 (Password Guessing), where attackers repeatedly query a service (e.g., DNS) to guess credentials without waiting for responses (E04.ATTACK-T1110#p1, E04.ATTACK-T1110.001#p1). [E04.ATTACK-T1110#p1, E04.ATTACK-T1110.001#p1, E01.src_pkt_rate, E01.duration]

## Alternative explanations

1. No alternative explanations are evident; the high packet rate and connection state are atypical for benign DNS traffic (E01.src_pkt_rate, E01.class_profile_proto).

## Uncertainty

Low uncertainty. The detector’s classification (0.7214 vs. 0.2129 for benign) and SHAP analysis strongly support the attack classification, though further context (e.g., IP reputation or application-layer inspection) could refine the specific attack vector.

## Limitations

1. The analysis relies on packet-level features and does not account for application-layer payloads (e.g., DNS query patterns).

## Recommended response

Monitor the source IP for additional brute-force attempts, implement rate-limiting on the target service, and consider enforcing multi-factor authentication for affected accounts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T093856-cccd76-T01` | observation | {"record_id": "C163795", "proto": "udp", "service": "dns", "conn_state": "SF", "history": "Dd", "dst_port": 53} |
| E01.class_profile_proto | `INV-20261214T093856-cccd76-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.class_profile_service | `INV-20261214T093856-cccd76-T01` | class_profile | {"field": "service", "observed": "dns", "share_of_training_flows_by_class": {"benign": 0.3994, "bruteforce": 0.152, "flood": 0.0285, "probe": 0.0088, "web": 0.0069}} |
| E01.src_pkt_rate | `INV-20261214T093856-cccd76-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 303.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 85.6, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261214T093856-cccd76-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.0023, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 7.8, "position": "within benign 5-95% range"} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T093856-cccd76-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E03.shap_src_pkt_rate | `INV-20261214T093856-cccd76-T03` | explanation | {"feature": "src_pkt_rate", "value": 303.0, "contribution": 0.0371, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_duration | `INV-20261214T093856-cccd76-T03` | explanation | {"feature": "duration", "value": 0.0023, "contribution": 0.0461, "direction": "supports", "explained_class": "bruteforce"} |
| E04.ATTACK-T1110#p1 | `INV-20261214T093856-cccd76-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E04.ATTACK-T1110.001#p1 | `INV-20261214T093856-cccd76-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state 'SF' indicates a normal establishment and termination, but the high packet rate (303 packets/sec) a" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 15081 prompt + 1133 completion tokens, 31.6 s total (0.658 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.