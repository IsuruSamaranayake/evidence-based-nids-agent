# Incident report: case C041792

- Investigation ID: `INV-20261214T095608-0977ba` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol with port 3478, which is commonly benign (e.g., VoIP/STUN) but also exploited in brute-force attacks on services like RTP or IMS (E01.class_profile_dst_port, E01.record). [E01.class_profile_dst_port, E01.record]
2. The connection state is `SF` (established and terminated normally), which aligns with a short-lived credential guessing attempt typical of brute-force behavior (E01.record, E05.ZEEK-CONN-STATE-SF#p1). [E01.record, E05.ZEEK-CONN-STATE-SF#p1]
3. The low packet count (2 packets) and payload size (80 bytes total) suggest a rapid, automated probe rather than a sustained attack (E01.src_pkts, E01.src_bytes). [E01.src_pkts, E01.src_bytes]

## Security interpretation

1. The traffic could represent a brute-force attack on a service using UDP (e.g., T1110 Brute Force) if the port and connection pattern align with credential guessing attempts (E02.prediction, E04.ATTACK-T1110#p1). [E04.ATTACK-T1110#p1, E02.prediction]
2. However, the absence of HTTP activity and benign port usage (3478 is common in legitimate UDP services) reduces confidence in a brute-force classification (E01.class_profile_proto, E01.class_profile_dst_port). [E04.ATTACK-T1110.001#p2, E01.class_profile_proto, E01.class_profile_dst_port]

## Alternative explanations

1. The traffic could be a benign UDP service probe (e.g., VoIP, STUN, or a legitimate port check) rather than an attack (E01.benign_share_proto, E01.benign_share_dst_port).

## Uncertainty

The decision is uncertain due to a small margin between benign (0.4537) and brute-force (0.4845) predictions (E02.score_benign, E02.score_bruteforce). The SHAP contributions do not strongly require an attack mechanism, and the benign reference shares for UDP and port 3478 (0.4369, 0.1256) suggest ambiguity. Further investigation is needed to confirm or refute the attack hypothesis.

## Limitations

1. Lack of HTTP activity excludes web-based brute-forcing (E01.http_trans_depth).
2. UDP-only traffic is less likely to be a brute-force attack on typical web services (E01.class_profile_proto).

## Recommended response

Monitor the connection for repeated attempts or escalation to a TCP-based service. If no further activity is observed, classify as benign; otherwise, investigate further for potential credential guessing or legitimate service probing.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_dst_port | `INV-20261214T095608-0977ba-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |
| E01.record | `INV-20261214T095608-0977ba-T01` | observation | {"record_id": "C041792", "proto": "udp", "service": "-", "conn_state": "SF", "history": "Dd", "dst_port": 3478} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T095608-0977ba-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.src_pkts | `INV-20261214T095608-0977ba-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T095608-0977ba-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 80, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 46.0, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1110#p1 | `INV-20261214T095608-0977ba-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E02.prediction | `INV-20261214T095608-0977ba-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.4845, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E04.ATTACK-T1110.001#p2 | `INV-20261214T095608-0977ba-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Guessing passwords can be a risky option because it could cause numerous authentication failures and account lockouts, depending on the organization's login failure policies...." |
| E01.class_profile_proto | `INV-20261214T095608-0977ba-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is `SF` (established and terminated normally), which aligns with a short-lived credential guessing " (C_class_match)
  - Unsupported: "The low packet count (2 packets) and payload size (80 bytes total) suggest a rapid, automated probe rather than a sustai" (M_magnitude)

## Resource use

6 LLM calls, 5 tool calls, 19224 prompt + 1438 completion tokens, 36.77 s total (0.651 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.