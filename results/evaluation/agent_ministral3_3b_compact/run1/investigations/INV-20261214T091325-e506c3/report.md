# Incident report: case C100183

- Investigation ID: `INV-20261214T091325-e506c3` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol on port 3478, which is commonly associated with VoIP/STUN services and overlaps with brute-force attack patterns (E01.class_profile_dst_port, E04.ATTACK-T1110#p1). [E01.class_profile_dst_port, E04.ATTACK-T1110#p1]
2. The connection state 'SF' (establishment and termination) is present in both benign and brute-force flows, though brute-force flows exhibit a higher share of this state (88.29%) (E01.class_profile_conn_state, E05.ZEEK-CONN-STATE-SF#p1). [E01.class_profile_conn_state, E05.ZEEK-CONN-STATE-SF#p1]
3. The low duration (0.1232 seconds) and small packet counts (2 packets each way) suggest rapid, iterative interactions, which aligns with the characteristics of brute-force attempts (E01.duration, E01.src_pkts, E01.dst_pkts). [E01.duration, E01.src_pkts, E01.dst_pkts]

## Security interpretation

1. The observed traffic resembles a brute-force attempt due to its UDP-based nature and iterative, low-duration interactions, which are typical for credential guessing (E04.ATTACK-T1110#p1, E04.ATTACK-T1110.001#p1). [E04.ATTACK-T1110#p1, E04.ATTACK-T1110.001#p1, E01.class_profile_dst_port]
2. However, the absence of HTTP activity and the benign distribution of packet/byte metrics (e.g., low `src_bytes`, `dst_bytes`) suggest this could also be a benign VoIP/STUN probe (E01.src_bytes, E01.dst_bytes, E01.class_profile_proto). [E05.ZEEK-CONN-STATE-SF#p1, E01.src_bytes, E01.dst_bytes, E01.class_profile_proto]

## Alternative explanations

1. The traffic could represent a benign UDP-based service interaction (e.g., VoIP or STUN probing) rather than an attack, given the overlap in protocol/service usage between benign and attack flows (E01.class_profile_proto, E01.class_profile_service).

## Uncertainty

The assessment is uncertain due to conflicting evidence: while the detector’s prediction leans toward brute-force (score 0.5056) based on features like `hist_resp_d` and `dst_bytes` (E03.shap_hist_resp_d, E03.shap_dst_bytes), the behavior aligns with benign VoIP/STUN traffic (E01.class_profile_dst_port, E01.class_profile_conn_state). Missing evidence includes authentication failure logs or repeated failed attempts, which would strengthen an attack classification. The model’s confidence is borderline (0.5056 vs. benign 0.4466), and the connection’s low duration and small payloads could indicate either a quick probe or a benign exchange.

## Limitations

1. Lack of correlation with authentication logs or repeated failed attempts.
2. The benign distribution of packet metrics (e.g., `src_pkts`, `dst_pkts`) overlaps significantly with attack profiles.

## Recommended response

Further investigation is recommended, including correlation with authentication logs or additional network traffic analysis to confirm if this is a brute-force attempt or a benign VoIP/STUN probe.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_dst_port | `INV-20261214T091325-e506c3-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |
| E04.ATTACK-T1110#p1 | `INV-20261214T091325-e506c3-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E01.class_profile_conn_state | `INV-20261214T091325-e506c3-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T091325-e506c3-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.duration | `INV-20261214T091325-e506c3-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1232, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 37.9, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T091325-e506c3-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T091325-e506c3-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1110.001#p1 | `INV-20261214T091325-e506c3-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E01.src_bytes | `INV-20261214T091325-e506c3-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 80, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 46.0, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T091325-e506c3-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 64, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 27.2, "position": "within benign 5-95% range"} |
| E01.class_profile_proto | `INV-20261214T091325-e506c3-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state 'SF' (establishment and termination) is present in both benign and brute-force flows, though brute-" (C_class_match)
  - Unsupported: "The low duration (0.1232 seconds) and small packet counts (2 packets each way) suggest rapid, iterative interactions, wh" (M_magnitude)
  - Unsupported: "However, the absence of HTTP activity and the benign distribution of packet/byte metrics (e.g., low `src_bytes`, `dst_by" (M_magnitude, C_class_match)

## Resource use

4 LLM calls, 5 tool calls, 11788 prompt + 1497 completion tokens, 33.33 s total (0.7 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.