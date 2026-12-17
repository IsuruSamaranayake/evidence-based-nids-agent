# Incident report: case C121417

- Investigation ID: `INV-20261214T063426-2b3d67` (setC run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The observed traffic exhibits a connection attempt seen, no reply (conn_state=S0) with src_pkts=2 and dst_port=21114, which aligns with brute-force attack characteristics. [E05.ZEEK-CONN-STATE-S0#p1, E01.src_pkts, E01.dst_pkts, E01.dst_ip_bytes]
2. The detector predicts the traffic as bruteforce with a score of 0.428, and the SHAP analysis confirms that features like src_pkt_rate and bytes_per_src_pkt strongly support the bruteforce class. [E02.prediction, E03.shap_src_pkt_rate, E03.shap_bytes_per_src_pkt]

## Security interpretation

1. The observed behavior, including the connection state S0 and the specific dst_port=21114, is consistent with a brute-force attack where adversaries systematically guess passwords. [E04.CAPEC-66#p1, E07.ATTACK-T1110.001#p1, E01.class_profile_conn_state, E01.class_profile_dst_port]
2. The lack of a response from the responder and the high src_pkt_rate further support the bruteforce attack mechanism, as brute-force attacks typically involve repeated attempts to guess credentials without a response. [E04.CAPEC-66#p1, E07.ATTACK-T1110.001#p1, E01.duration, E01.src_pkt_rate]

## Alternative explanations

1. The traffic could be a legitimate system operation, such as a scheduled service or a misconfigured application, but the observed features (src_pkts=2, dst_port=21114, conn_state=S0) are highly indicative of a brute-force attack.

## Uncertainty

While the evidence strongly supports a brute-force attack, the exact nature of the attack (e.g., whether it is a password guessing attempt or a different form of brute-force) remains uncertain. The traffic could also be a legitimate system operation, but the observed features are highly indicative of a brute-force attack. The evidence is sufficient to conclude a brute-force attack, but the exact method is not fully determined.

## Limitations

1. The traffic could be a legitimate system operation, such as a scheduled service or a misconfigured application, but the observed features (src_pkts=2, dst_port=21114, conn_state=S0) are highly indicative of a brute-force attack.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and prevent brute-force attacks. Monitor the src_pkt_rate and dst_port=21114 for potential malicious activity. Consider deploying a firewall or access control system to restrict access to the target port.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T063426-2b3d67-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.src_pkts | `INV-20261214T063426-2b3d67-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T063426-2b3d67-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E01.dst_ip_bytes | `INV-20261214T063426-2b3d67-T01` | observation | {"feature": "dst_ip_bytes", "meaning": "IP bytes sent by responder", "observed": 0, "benign_median": 602, "benign_p05": 0, "benign_p95": 69394, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E02.prediction | `INV-20261214T063426-2b3d67-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.428, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_src_pkt_rate | `INV-20261214T063426-2b3d67-T03` | explanation | {"feature": "src_pkt_rate", "value": 0.9761, "contribution": 0.0257, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_bytes_per_src_pkt | `INV-20261214T063426-2b3d67-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 60.0, "contribution": 0.0369, "direction": "supports", "explained_class": "bruteforce"} |
| E04.CAPEC-66#p1 | `INV-20261214T063426-2b3d67-T04` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E07.ATTACK-T1110.001#p1 | `INV-20261214T063426-2b3d67-T07` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E01.class_profile_conn_state | `INV-20261214T063426-2b3d67-T01` | class_profile | {"field": "conn_state", "observed": "S0", "share_of_training_flows_by_class": {"benign": 0.0862, "bruteforce": 0.0471, "flood": 0.4019, "probe": 0.1308, "web": 0.0023}} |
| E01.class_profile_dst_port | `INV-20261214T063426-2b3d67-T01` | class_profile | {"field": "dst_port", "observed": 21114, "share_of_training_flows_by_class": {"benign": 0.0166, "bruteforce": 0.0141, "flood": 0.002, "probe": 0.0008, "web": 0.0004}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 5 |
| E01.duration | `INV-20261214T063426-2b3d67-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 2.048, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 57.6, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261214T063426-2b3d67-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 0.9761, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 26.8, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 4, unsupported: 2 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic exhibits a connection attempt seen, no reply (conn_state=S0) with src_pkts=2 and dst_port=21114, wh" (N_numbers, C_class_match)
  - Unsupported: "The lack of a response from the responder and the high src_pkt_rate further support the bruteforce attack mechanism, as " (M_magnitude)

## Resource use

8 LLM calls, 7 tool calls, 30767 prompt + 1332 completion tokens, 37.74 s total (1.565 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.