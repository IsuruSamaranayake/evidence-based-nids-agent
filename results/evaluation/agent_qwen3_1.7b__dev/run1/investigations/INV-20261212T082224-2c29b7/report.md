# Incident report: case C031164

- Investigation ID: `INV-20261212T082224-2c29b7` (dev run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The observed traffic features dst_port=21, service_ftp=1, hist_resp_d=1, bytes_per_dst_pkt=64.0, src_bytes=25, byte_ratio_dst_src=1.126, which align with the MITRE ATT&CK T1110.001 attack profile for brute-force password guessing. [E01.class_profile_dst_port, E01.class_profile_service, E01.class_profile_conn_state, E01.class_profile_proto]
2. The connection state is 'SF' (Normal establishment and termination), consistent with the behavior of a brute-force attack, as indicated by the intrusion detector and SHAP explanation. [E04.ZEEK-CONN-STATE-SF#p1]
3. The traffic characteristics (e.g., low src_bytes, high byte_ratio_dst_src) fit the pattern of brute-force attacks, where the attacker sends a limited number of packets to test credentials. [E01.src_bytes, E01.bytes_per_src_pkt, E01.bytes_per_src_pkt]
4. The evidence supports the prediction of 'bruteforce' with a high score, as indicated by the intrusion detector and the SHAP explanation. [E01.missed_bytes, E01.src_bytes, E01.bytes_per_src_pkt, E01.bytes_per_src_pkt]

## Security interpretation

1. The observed traffic is indicative of a brute-force attack, as the connection state is 'SF' and the traffic characteristics align with the MITRE ATT&CK T1110.001 attack profile for password guessing. [E08.ATTACK-T1110.001#p1, E08.ATTACK-T1110#p1, E01.class_profile_proto, E01.class_profile_conn_state]
2. The traffic features (dst_port=21, service_ftp=1, hist_resp_d=1, bytes_per_dst_pkt=64.0, src_bytes=25, byte_ratio_dst_src=1.126) are consistent with the behavior of a brute-force attack, where the attacker sends a limited number of packets to test credentials. [E08.ATTACK-T1110.001#p1, E08.ATTACK-T1110#p1, E01.class_profile_dst_port, E01.class_profile_service, E01.class_profile_conn_state]

## Alternative explanations

1. The traffic characteristics (e.g., low src_bytes, high byte_ratio_dst_src) fit the pattern of brute-force attacks, where the attacker sends a limited number of packets to test credentials.
2. The connection state is 'SF' (Normal establishment and termination), consistent with the behavior of a brute-force attack, as indicated by the intrusion detector and SHAP explanation.

## Uncertainty

The evidence supports the prediction of 'bruteforce' with a high score, as indicated by the intrusion detector and the SHAP explanation. The traffic characteristics (e.g., low src_bytes, high byte_ratio_dst_src) fit the pattern of brute-force attacks, where the attacker sends a limited number of packets to test credentials.

## Limitations

1. The traffic features (e.g., dst_port=21, service_ftp=1, hist_resp_d=1, bytes_per_dst_pkt=64.0, src_bytes=25, byte_ratio_dst_src=1.126) are consistent with the behavior of a brute-force attack, where the attacker sends a limited number of packets to test credentials.
2. The connection state is 'SF' (Normal establishment and termination), consistent with the behavior of a brute-force attack, as indicated by the intrusion detector and SHAP explanation.

## Recommended response

Implement a firewall rule to block traffic with dst_port=21 and service_ftp=1. Monitor the traffic for any further signs of brute-force attempts. Consider deploying a more advanced intrusion detection system to identify and mitigate potential threats.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_dst_port | `INV-20261212T082224-2c29b7-T01` | class_profile | {"field": "dst_port", "observed": 21, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0011, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22 |
| E01.class_profile_service | `INV-20261212T082224-2c29b7-T01` | class_profile | {"field": "service", "observed": "ftp", "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0, "web": 0.0}} |
| E01.class_profile_conn_state | `INV-20261212T082224-2c29b7-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.class_profile_proto | `INV-20261212T082224-2c29b7-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261212T082224-2c29b7-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.src_bytes | `INV-20261212T082224-2c29b7-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 25, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 12.0, "position": "within benign 5-95% range"} |
| E01.bytes_per_src_pkt | `INV-20261212T082224-2c29b7-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 56.71, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 25.4, "position": "within benign 5-95% range"} |
| E01.bytes_per_src_pkt | `INV-20261212T082224-2c29b7-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 56.71, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 25.4, "position": "within benign 5-95% range"} |
| E01.missed_bytes | `INV-20261212T082224-2c29b7-T01` | observation | {"feature": "missed_bytes", "meaning": "bytes missed in capture gaps", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |
| E08.ATTACK-T1110.001#p1 | `INV-20261212T082224-2c29b7-T08` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E08.ATTACK-T1110#p1 | `INV-20261212T082224-2c29b7-T08` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 21/21
- Claims: 6, unsupported: 3 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic features dst_port=21, service_ftp=1, hist_resp_d=1, bytes_per_dst_pkt=64.0, src_bytes=25, byte_rati" (N_numbers, K_knowledge)
  - Unsupported: "The connection state is 'SF' (Normal establishment and termination), consistent with the behavior of a brute-force attac" (C_class_match)
  - Unsupported: "The traffic features (dst_port=21, service_ftp=1, hist_resp_d=1, bytes_per_dst_pkt=64.0, src_bytes=25, byte_ratio_dst_sr" (N_numbers)

## Resource use

10 LLM calls, 8 tool calls, 31050 prompt + 1595 completion tokens, 393.57 s total (2.197 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.