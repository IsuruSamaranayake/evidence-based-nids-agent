# Incident report: case C161876

- Investigation ID: `INV-20261214T095239-1109d2` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection state 'S0' (attempt seen, no reply) aligns with repeated connection attempts, a common indicator of brute-force activity (E05.ZEEK-CONN-STATE-S0#p1). [E05.ZEEK-CONN-STATE-S0#p1]
2. The packet rate (3949 packets/sec) exceeds the 95th percentile for benign flows (E01.src_pkt_rate), suggesting an unusually high volume of connection attempts. [E01.src_pkt_rate]
3. The port 5351 is rare in benign flows but appears in some brute-force cases (E01.class_profile_dst_port). [E01.class_profile_dst_port]

## Security interpretation

1. While the high packet rate and connection state 'S0' suggest potential brute-force activity, the UDP protocol and lack of server responses (dst_pkts = 0) are atypical for credential guessing attacks, which typically involve TCP-based authentication attempts (E01.src_pkt_rate, E01.dst_pkts, E01.class [E04.ATTACK-T1110#p1, E04.ATTACK-T1110.001#p1, E01.src_pkt_rate, E01.dst_pkts, E01.class_profile_proto]
2. The extremely short connection duration (below the 5th percentile) and absence of HTTP transaction depth (E01.http_trans_depth) further weaken the likelihood of a brute-force attack, as such attacks usually involve longer-lived interactions. [E04.ATTACK-T1110#p1, E04.ATTACK-T1110.001#p2, E01.duration, E01.http_trans_depth]

## Alternative explanations

1. The traffic could be a legitimate UDP-based service (e.g., DNS over UDP) with no malicious intent, given the benign protocol share (E01.benign_share_proto).
2. The detector’s prediction of brute-force may be influenced by the high packet rate and rare port, but the lack of server replies and UDP protocol make this unlikely.

## Uncertainty

The assessment is uncertain due to conflicting evidence: while the connection state and packet rate support a potential brute-force scenario, the UDP protocol, lack of server responses, and short duration contradict typical brute-force behavior. Additional context (e.g., application-layer inspection or server logs) is required to resolve ambiguity.

## Limitations

1. The detector’s explanation relies on SHAP values that do not fully account for the atypical UDP-only, no-reply nature of the traffic (E03.shap_src_ip_bytes, E03.shap_dst_port).
2. Missing evidence (e.g., Zeek history flags for responder activity) prevents a definitive classification.

## Recommended response

Monitor the flow for repeated attempts or escalate if further investigation reveals suspicious patterns (e.g., repeated UDP connections to the same port).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T095239-1109d2-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.src_pkt_rate | `INV-20261214T095239-1109d2-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 3949.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.8, "position": "above benign 95th percentile"} |
| E01.class_profile_dst_port | `INV-20261214T095239-1109d2-T01` | class_profile | {"field": "dst_port", "observed": 5351, "share_of_training_flows_by_class": {"benign": 0.0028, "bruteforce": 0.0046, "flood": 0.0011, "probe": 0.0004, "web": 0.0005}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 5 |
| E04.ATTACK-T1110#p1 | `INV-20261214T095239-1109d2-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E04.ATTACK-T1110.001#p1 | `INV-20261214T095239-1109d2-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E01.dst_pkts | `INV-20261214T095239-1109d2-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E01.class_profile_proto | `INV-20261214T095239-1109d2-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E04.ATTACK-T1110.001#p2 | `INV-20261214T095239-1109d2-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Guessing passwords can be a risky option because it could cause numerous authentication failures and account lockouts, depending on the organization's login failure policies...." |
| E01.duration | `INV-20261214T095239-1109d2-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 1.3e-05, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 0.6, "position": "below benign 5th percentile"} |
| E01.http_trans_depth | `INV-20261214T095239-1109d2-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 46.8, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state 'S0' (attempt seen, no reply) aligns with repeated connection attempts, a common indicator of brute" (C_class_match)
  - Unsupported: "While the high packet rate and connection state 'S0' suggest potential brute-force activity, the UDP protocol and lack o" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 14961 prompt + 1271 completion tokens, 32.87 s total (0.657 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.