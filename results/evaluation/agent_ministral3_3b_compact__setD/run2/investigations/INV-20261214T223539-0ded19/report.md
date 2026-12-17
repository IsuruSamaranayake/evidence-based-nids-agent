# Incident report: case C156739

- Investigation ID: `INV-20261214T223539-0ded19` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection duration (0.000292s) is below the benign 5th percentile, suggesting rapid, short-lived TCP handshakes. [E01.duration]
2. The packet rate (25540 pps) exceeds the benign 95th percentile (1182 pps), indicating an unusually high volume of packets. [E01.src_pkt_rate]
3. The TCP connection state 'SF' aligns with normal handshake termination, but the rapid packet flow suggests repeated connection attempts. [E01.record, E01.benign_share_conn_state, E05.ZEEK-CONN-STATE-SF#p1]

## Security interpretation

1. The high packet rate and short duration could indicate a legitimate high-throughput service (e.g., a load balancer or non-authenticated service), rather than a brute-force attack. [E04.ATTACK-T1110#p1, E04.ATTACK-T1110.001#p1, E01.src_pkt_rate, E01.duration, E01.class_profile_dst_port]
2. The model’s SHAP analysis highlights features like `src_bytes` and `src_ip_bytes` as contributing to the bruteforce prediction, but these could also reflect benign high-throughput traffic. [E04.ATTACK-T1110#p1, E04.ATTACK-T1110.001#p2, E03.shap_src_bytes, E03.shap_src_ip_bytes]

## Alternative explanations

1. The benign reference flow allows for TCP connections with high packet rates and short durations, particularly on port 8080, which is common for web services.
2. The absence of HTTP interaction (e.g., `is_GET_mthd=0`, `http_status_error=0`) and the lack of authentication failure indicators (e.g., repeated failed logins) weaken the attribution to brute-force.

## Uncertainty

The evidence conflicts between high packet rate (suggesting brute-force) and benign reference flow characteristics (e.g., TCP SF state, port 8080) creates ambiguity. The model’s prediction lacks strong discriminatory power, and additional context (e.g., repeated flows or authentication failures) is required to confirm or refute the attack hypothesis. The decision is based on insufficient evidence to definitively classify this as benign or malicious.

## Limitations

1. The detector’s prediction relies on SHAP explanations that do not explain causality but only model behavior.
2. Missing evidence includes repeated flows, authentication failures, or other indicators of brute-force (e.g., HTTP 401/403 errors).

## Recommended response

Monitor the flow for repeated or prolonged activity. If this is part of a larger pattern (e.g., multiple short-lived connections), investigate further to determine if it aligns with legitimate high-throughput services or a brute-force attempt. If authentication failures or other attack indicators (e.g., failed logins) are observed, classify as suspicious; otherwise, classify as benign pending further context.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261214T223539-0ded19-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000292, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 2.6, "position": "below benign 5th percentile"} |
| E01.src_pkt_rate | `INV-20261214T223539-0ded19-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 25540.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 99.6, "position": "above benign 95th percentile"} |
| E01.record | `INV-20261214T223539-0ded19-T01` | observation | {"record_id": "C156739", "proto": "tcp", "service": "-", "conn_state": "SF", "history": "ShADTaTdtFf", "dst_port": 8080} |
| E01.benign_share_conn_state | `INV-20261214T223539-0ded19-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T223539-0ded19-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ATTACK-T1110#p1 | `INV-20261214T223539-0ded19-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E04.ATTACK-T1110.001#p1 | `INV-20261214T223539-0ded19-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E01.class_profile_dst_port | `INV-20261214T223539-0ded19-T01` | class_profile | {"field": "dst_port", "observed": 8080, "share_of_training_flows_by_class": {"benign": 0.0312, "bruteforce": 0.0303, "flood": 0.0685, "probe": 0.0046, "web": 0.0012}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 5 |
| E04.ATTACK-T1110.001#p2 | `INV-20261214T223539-0ded19-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Guessing passwords can be a risky option because it could cause numerous authentication failures and account lockouts, depending on the organization's login failure policies...." |
| E03.shap_src_bytes | `INV-20261214T223539-0ded19-T03` | explanation | {"feature": "src_bytes", "value": 290, "contribution": 0.0291, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_src_ip_bytes | `INV-20261214T223539-0ded19-T03` | explanation | {"feature": "src_ip_bytes", "value": 2610, "contribution": 0.0245, "direction": "supports", "explained_class": "bruteforce"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The high packet rate and short duration could indicate a legitimate high-throughput service (e.g., a load balancer or no" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15502 prompt + 1472 completion tokens, 35.16 s total (0.456 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.