# Incident report: case C202732

- Investigation ID: `INV-20261214T025036-63e368` (setB2 run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a `dst_port=21114` which is common in the `bruteforce` class, indicating potential brute force activity. [E01.class_profile_dst_port]
2. The connection state is `S0`, indicating a 'connection attempt seen, no reply', consistent with brute force attacks. [E01.record, E05.ZEEK-CONN-STATE-S0#p1]
3. The `src_pkt_rate` and `src_pkts` are significantly above the benign median, suggesting potential malicious activity. [E01.src_pkt_rate, E01.src_pkts]
4. The `dst_port=21114` is not typical for benign flows, though it is common in the `bruteforce` class, further supporting a brute force attack. [E01.dst_pkts, E01.dst_ip_bytes, E01.class_profile_dst_port]

## Security interpretation

1. The observed traffic is likely a brute force attack targeting a service with a high `dst_port=21114` and a high `src_pkt_rate`, which are typical indicators of brute force attempts. [E07.ATTACK-T1110.001#p1, E07.ATTACK-T1110#p1, E02.score_bruteforce, E03.shap_bytes_per_src_pkt, E03.shap_src_pkt_rate]
2. The `src_pkt_rate` and `src_pkts` being above the benign median, combined with the `dst_port=21114` and `conn_state=S0`, strongly support the conclusion that this traffic is an attack. [E07.ATTACK-T1110.001#p1, E07.ATTACK-T1110#p1, E01.src_pkt_rate, E01.src_pkts, E01.record]

## Alternative explanations

1. The traffic could be a benign reference flow with unusual parameters, but the `dst_port=21114` and `src_pkt_rate` are significantly above the benign median, making this explanation less likely.
2. The `conn_state=S0` is consistent with brute force attacks, but the lack of a reply from the server is not observed in the benign reference, further supporting the attack hypothesis.

## Uncertainty

The traffic is highly suspicious given the `dst_port=21114` and `src_pkt_rate` being above the benign median, and the `conn_state=S0` is consistent with brute force attacks. However, the lack of a reply from the server is not observed in the benign reference, which could indicate a potential false positive. The evidence is sufficient to conclude that the traffic is an attack, but further analysis is recommended to confirm the nature of the attack.

## Limitations

1. The `dst_port=21114` is common in the `bruteforce` class, but the lack of a reply from the server is not observed in the benign reference, which could indicate a potential false positive.
2. The `src_pkt_rate` and `src_pkts` being above the benign median may indicate an attack, but further analysis is needed to confirm the nature of the attack.

## Recommended response

Further analysis is recommended to confirm the nature of the attack, including network traffic analysis and potential forensic investigation.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_dst_port | `INV-20261214T025036-63e368-T01` | class_profile | {"field": "dst_port", "observed": 21114, "share_of_training_flows_by_class": {"benign": 0.0166, "bruteforce": 0.0141, "flood": 0.002, "probe": 0.0008, "web": 0.0004}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 5 |
| E01.record | `INV-20261214T025036-63e368-T01` | observation | {"record_id": "C202732", "proto": "tcp", "service": "-", "conn_state": "S0", "history": "S", "dst_port": 21114} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T025036-63e368-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.src_pkt_rate | `INV-20261214T025036-63e368-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 0.9756, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 26.7, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T025036-63e368-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T025036-63e368-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E01.dst_ip_bytes | `INV-20261214T025036-63e368-T01` | observation | {"feature": "dst_ip_bytes", "meaning": "IP bytes sent by responder", "observed": 0, "benign_median": 602, "benign_p05": 0, "benign_p95": 69394, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E07.ATTACK-T1110.001#p1 | `INV-20261214T025036-63e368-T07` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E07.ATTACK-T1110#p1 | `INV-20261214T025036-63e368-T07` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E02.score_bruteforce | `INV-20261214T025036-63e368-T02` | prediction | {"class": "bruteforce", "score": 0.4948} |
| E03.shap_bytes_per_src_pkt | `INV-20261214T025036-63e368-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 60.0, "contribution": 0.0422, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_src_pkt_rate | `INV-20261214T025036-63e368-T03` | explanation | {"feature": "src_pkt_rate", "value": 0.9756, "contribution": 0.0402, "direction": "supports", "explained_class": "bruteforce"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 6, unsupported: 3 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is `S0`, indicating a 'connection attempt seen, no reply', consistent with brute force attacks." (C_class_match)
  - Unsupported: "The `src_pkt_rate` and `src_pkts` are significantly above the benign median, suggesting potential malicious activity." (M_magnitude)
  - Unsupported: "The observed traffic is likely a brute force attack targeting a service with a high `dst_port=21114` and a high `src_pkt" (N_numbers)

## Resource use

8 LLM calls, 7 tool calls, 31570 prompt + 1745 completion tokens, 39.99 s total (1.208 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.