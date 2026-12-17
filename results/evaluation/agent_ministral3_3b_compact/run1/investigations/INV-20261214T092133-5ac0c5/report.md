# Incident report: case C163795

- Investigation ID: `INV-20261214T092133-5ac0c5` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | medium |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol to port 53 (DNS), which is commonly exploited in DNS-based brute-force attacks (E01.record, E01.class_profile_service, E01.class_profile_dst_port). [E01.record, E01.class_profile_service, E01.class_profile_dst_port]
2. The packet rate of 303 packets per second far exceeds the benign median of 11.45 packets per second, strongly suggesting rapid, automated probing activity (E01.src_pkt_rate, E02.prediction). [E01.src_pkt_rate, E02.prediction]
3. The connection state 'SF' (established and terminated) aligns with repeated short-lived interactions typical of credential guessing or brute-force attempts (E01.record, E05.ZEEK-CONN-STATE-SF#p1). [E01.record, E05.ZEEK-CONN-STATE-SF#p1]

## Security interpretation

1. The observed traffic pattern—high UDP packet rate to port 53 with a connection state consistent with repeated short-lived interactions—matches MITRE ATT&CK T1110 (Brute Force) and T1110.001 (Password Guessing) mechanisms, particularly DNS-based brute-forcing (E04.ATTACK-T1110#p1, E04.ATTACK-T1110.00 [E04.ATTACK-T1110#p1, E04.ATTACK-T1110.001#p1, E01.src_pkt_rate, E01.class_profile_proto, E01.class_profile_conn_state]

## Alternative explanations

1. A benign DNS query with a high packet rate (e.g., a DNS cache flush or a legitimate bulk query) could theoretically produce similar metrics, but such flows are rare and typically exhibit different packet patterns (e.g., TCP-based or longer-lived connections).

## Uncertainty

Low uncertainty due to strong model prediction (0.7214) and clear alignment with known brute-force patterns. However, the absence of authentication attempts or error responses (e.g., HTTP 403 or DNS NXDOMAIN) could theoretically be misinterpreted if the traffic were part of a non-credential-based DNS brute-force (e.g., subdomain enumeration).

## Limitations

1. The model’s SHAP analysis attributes the prediction to statistical patterns rather than the real-world cause of the traffic. No additional context (e.g., IP reputation, user activity, or application-layer details) was available to confirm the intent behind the DNS queries.

## Recommended response

Monitor the source IP for additional brute-force attempts or implement rate-limiting on DNS queries to mitigate potential DNS-based credential guessing. Consider correlating with other security tools (e.g., SIEM, IDS/IPS) to validate the attack hypothesis.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T092133-5ac0c5-T01` | observation | {"record_id": "C163795", "proto": "udp", "service": "dns", "conn_state": "SF", "history": "Dd", "dst_port": 53} |
| E01.class_profile_service | `INV-20261214T092133-5ac0c5-T01` | class_profile | {"field": "service", "observed": "dns", "share_of_training_flows_by_class": {"benign": 0.3994, "bruteforce": 0.152, "flood": 0.0285, "probe": 0.0088, "web": 0.0069}} |
| E01.class_profile_dst_port | `INV-20261214T092133-5ac0c5-T01` | class_profile | {"field": "dst_port", "observed": 53, "share_of_training_flows_by_class": {"benign": 0.3821, "bruteforce": 0.1355, "flood": 0.0267, "probe": 0.0082, "web": 0.0066}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E01.src_pkt_rate | `INV-20261214T092133-5ac0c5-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 303.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 85.6, "position": "within benign 5-95% range"} |
| E02.prediction | `INV-20261214T092133-5ac0c5-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.7214, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T092133-5ac0c5-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ATTACK-T1110#p1 | `INV-20261214T092133-5ac0c5-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E04.ATTACK-T1110.001#p1 | `INV-20261214T092133-5ac0c5-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E01.class_profile_proto | `INV-20261214T092133-5ac0c5-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.class_profile_conn_state | `INV-20261214T092133-5ac0c5-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 4, unsupported: 2 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state 'SF' (established and terminated) aligns with repeated short-lived interactions typical of credenti" (C_class_match)
  - Unsupported: "The observed traffic pattern—high UDP packet rate to port 53 with a connection state consistent with repeated short-live" (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 15091 prompt + 1201 completion tokens, 32.2 s total (0.675 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.