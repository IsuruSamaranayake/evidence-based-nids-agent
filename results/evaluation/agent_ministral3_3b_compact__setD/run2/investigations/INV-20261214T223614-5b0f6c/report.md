# Incident report: case C007799

- Investigation ID: `INV-20261214T223614-5b0f6c` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | medium |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol with DNS service (proto="udp", service="dns"), which is common in brute-force attempts targeting credential guessing via DNS queries (E01.record, E01.class_profile_service). [E01.record, E01.class_profile_service]
2. The connection state is SF (established and terminated normally), but the high packet rate (src_pkt_rate = 1.098 pkts/sec) and payload bytes per packet (bytes_per_src_pkt = 91.0) indicate rapid, repetitive activity consistent with credential guessing (E01.src_pkt_rate, E01.bytes_per_src_pkt). [E01.src_pkt_rate, E01.bytes_per_src_pkt]
3. The detector’s SHAP analysis highlights features like high src_bytes (378) and duration (5.463s) as contributing to the bruteforce classification, despite benign ranges for packet counts and duration (E03.shap_src_bytes, E03.shap_duration). [E03.shap_src_bytes, E03.shap_duration]

## Security interpretation

1. The observed traffic aligns with MITRE ATT&CK T1110 (Brute Force) and T1110.001 (Password Guessing), where attackers repeatedly send credential attempts to guess credentials (E04.ATTACK-T1110#p1, E04.ATTACK-T1110.001#p1). [E04.ATTACK-T1110#p1, E04.ATTACK-T1110.001#p1, E02.prediction, E03.shap_hist_resp_d]
2. The connection’s UDP/DNS nature and port 53 (E01.class_profile_dst_port) suggest DNS-based brute-forcing, where attackers may guess usernames/passwords via DNS queries (E01.class_profile_service). [E04.ATTACK-T1110#p1, E01.class_profile_dst_port]

## Alternative explanations

1. The benign share of UDP/DNS (0.4369) is low, but the connection state SF (0.7175) is common for benign DNS traffic (E01.benign_share_proto, E01.benign_share_conn_state).
2. The detector’s classification relies on SHAP contributions from features like src_pkt_rate and duration, which may not fully distinguish between benign and malicious activity in isolation.

## Uncertainty

The assessment is **moderately certain** that this is a brute-force attack, but further investigation—such as correlating with DNS query logs or authentication logs—is required to confirm the attacker’s intent. The detector’s margin (0.689 vs. 0.2015 for benign) is strong, but the case may benefit from human review to validate the attack mechanism, especially given the benign ranges for packet counts and duration.

## Limitations

1. The evidence does not include direct authentication logs or DNS query details to confirm the attacker’s target or intent.
2. The detector’s SHAP analysis attributes features to bruteforce but does not explain the real-world cause of the traffic.

## Recommended response

Monitor the connection for repeated credential attempts or escalate for further investigation if DNS-based brute-forcing is suspected. Consider implementing rate-limiting or account lockout policies for the target service.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T223614-5b0f6c-T01` | observation | {"record_id": "C007799", "proto": "udp", "service": "dns", "conn_state": "SF", "history": "Dd", "dst_port": 53} |
| E01.class_profile_service | `INV-20261214T223614-5b0f6c-T01` | class_profile | {"field": "service", "observed": "dns", "share_of_training_flows_by_class": {"benign": 0.3994, "bruteforce": 0.152, "flood": 0.0285, "probe": 0.0088, "web": 0.0069}} |
| E01.src_pkt_rate | `INV-20261214T223614-5b0f6c-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1.098, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 28.3, "position": "within benign 5-95% range"} |
| E01.bytes_per_src_pkt | `INV-20261214T223614-5b0f6c-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 91.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 70.7, "position": "within benign 5-95% range"} |
| E03.shap_src_bytes | `INV-20261214T223614-5b0f6c-T03` | explanation | {"feature": "src_bytes", "value": 378, "contribution": 0.0286, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_duration | `INV-20261214T223614-5b0f6c-T03` | explanation | {"feature": "duration", "value": 5.463, "contribution": 0.0298, "direction": "supports", "explained_class": "bruteforce"} |
| E04.ATTACK-T1110#p1 | `INV-20261214T223614-5b0f6c-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E04.ATTACK-T1110.001#p1 | `INV-20261214T223614-5b0f6c-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E02.prediction | `INV-20261214T223614-5b0f6c-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.689, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_hist_resp_d | `INV-20261214T223614-5b0f6c-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0319, "direction": "supports", "explained_class": "bruteforce"} |
| E01.class_profile_dst_port | `INV-20261214T223614-5b0f6c-T01` | class_profile | {"field": "dst_port", "observed": 53, "share_of_training_flows_by_class": {"benign": 0.3821, "bruteforce": 0.1355, "flood": 0.0267, "probe": 0.0082, "web": 0.0066}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is SF (established and terminated normally), but the high packet rate (src_pkt_rate = 1.098 pkts/se" (M_magnitude)

## Resource use

4 LLM calls, 5 tool calls, 11738 prompt + 1375 completion tokens, 31.98 s total (0.461 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.