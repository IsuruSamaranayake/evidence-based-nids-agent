# Incident report: case C187065

- Investigation ID: `INV-20261214T092834-8d8484` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection duration (21.88 seconds) and packet counts (12 src_pkts, 19 dst_pkts) are within the benign 5-95% range, despite the high packet ratio (1.462) aligning with repeated interactions. [E01.duration, E01.src_pkts, E01.dst_pkts, E01.pkt_ratio_dst_src]
2. The Zeek connection state `SF` (established and terminated) is common in both benign and brute-force flows, though the high `hist_len` (12) suggests multiple interactions, which may indicate brute-force attempts. [E01.hist_len, E05.ZEEK-CONN-STATE-SF#p1]

## Security interpretation

1. The high `dst_bytes` (3891) and `bytes_per_dst_pkt` (245.4) values, as explained by SHAP analysis (E03.shap_bytes_per_dst_pkt), suggest repeated, resource-intensive interactions, which could theoretically support brute-force behavior. [E04.ATTACK-T1110#p1, E04.ATTACK-T1110.001#p1, E03.shap_bytes_per_dst_pkt, E01.dst_bytes]
2. However, the use of `service= [E04.ATTACK-T1110#p1, E04.ATTACK-T1110.001#p1, E01.class_profile_service, E01.src_bytes]

## Alternative explanations

1. The benign reference share for `proto=
2. tcp

## Uncertainty

The assessment is uncertain due to conflicting evidence: while the detector’s high bruteforce score (0.9387) is supported by features like packet ratio and byte counts, the use of SSL (E01.class_profile_service) and the benign distribution of similar flows (E01.benign_share_proto) suggest this may not be an attack. Additional context or deeper inspection of the SSL handshake and authentication attempts is required to resolve this.

## Limitations

1. E01.http_trans_depth
2. E01.files_total_bytes

## Recommended response

Conduct a manual review of the SSL handshake logs and authentication attempts to determine if this flow aligns with brute-force behavior or is benign.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261214T092834-8d8484-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 21.88, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 77.6, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T092834-8d8484-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T092834-8d8484-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 19, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 76.7, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261214T092834-8d8484-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 1.462, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 88.6, "position": "within benign 5-95% ran |
| E01.hist_len | `INV-20261214T092834-8d8484-T01` | observation | {"feature": "hist_len", "meaning": "number of events in the Zeek history string", "observed": 12, "benign_median": 2, "benign_p05": 1, "benign_p95": 12, "benign_percentile_of_observed": 95.0, "position": "within benign 5-95% range"} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T092834-8d8484-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ATTACK-T1110#p1 | `INV-20261214T092834-8d8484-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E04.ATTACK-T1110.001#p1 | `INV-20261214T092834-8d8484-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E03.shap_bytes_per_dst_pkt | `INV-20261214T092834-8d8484-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 245.4, "contribution": 0.055, "direction": "supports", "explained_class": "bruteforce"} |
| E01.dst_bytes | `INV-20261214T092834-8d8484-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 3891, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 80.4, "position": "within benign 5-95% range"} |
| E01.class_profile_service | `INV-20261214T092834-8d8484-T01` | class_profile | {"field": "service", "observed": "ssl", "share_of_training_flows_by_class": {"benign": 0.2227, "bruteforce": 0.2133, "flood": 0.0241, "probe": 0.0026, "web": 0.0024}} |
| E01.src_bytes | `INV-20261214T092834-8d8484-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 375, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 69.1, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 4, unsupported: 3 (rate 0.75)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection duration (21.88 seconds) and packet counts (12 src_pkts, 19 dst_pkts) are within the benign 5-95% range, " (M_magnitude)
  - Unsupported: "The Zeek connection state `SF` (established and terminated) is common in both benign and brute-force flows, though the h" (M_magnitude, C_class_match)
  - Unsupported: "The high `dst_bytes` (3891) and `bytes_per_dst_pkt` (245.4) values, as explained by SHAP analysis (E03.shap_bytes_per_ds" (M_magnitude)

## Resource use

6 LLM calls, 6 tool calls, 19861 prompt + 1528 completion tokens, 38.65 s total (0.649 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.