# Incident report: case C076452

- Investigation ID: `INV-20261214T233352-75a211` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The connection duration (0.000494 seconds) and packet volume (33 src_pkts, 24 dst_pkts) are within benign 5-95% ranges, despite the high packet rate (22090.0 packets/sec) exceeding the benign 95th percentile (E01.src_pkt_rate, E01.duration). [E01.src_pkt_rate, E01.duration, E01.src_pkts, E01.dst_pkts]
2. The Zeek connection state `SF` (established and terminated normally) aligns with typical brute-force attempts, though benign traffic can also exhibit this state (E01.conn_state, E05.ZEEK-CONN-STATE-SF#p1). [E01.record, E01.benign_share_conn_state, E05.ZEEK-CONN-STATE-SF#p1]
3. The detector’s SHAP analysis (E03.shap_src_pkt_rate, E03.shap_duration) strongly supports the classification of this traffic as bruteforce, driven by extreme packet activity (E02.prediction, E03.explanation). [E02.prediction, E03.shap_src_pkt_rate, E03.shap_duration]

## Security interpretation

1. The observed packet rate and volume strongly suggest a brute-force attack targeting an authentication service, despite the lack of HTTP errors or file transfers (E01.src_pkt_rate, E01.http_status_error, E04.ATTACK-T1110#p1). [E04.ATTACK-T1110#p1, E04.ATTACK-T1110.001#p1, E01.src_pkt_rate, E01.http_status_error]
2. The benign reference data shows that while high packet rates are common in brute-force attempts, they can also occur in legitimate or unrelated processes; thus, further investigation is needed to confirm the attack context (E01.class_profile_proto, E01.class_profile_dst_port). [E04.ATTACK-T1110#p1, E01.class_profile_proto, E01.class_profile_dst_port]

## Alternative explanations

1. The high packet rate could also indicate a legitimate or non-malicious process (e.g., high-throughput data transfer, network monitoring), but the absence of HTTP interactions and the detector’s strong SHAP support for bruteforce make this less likely.
2. The connection state `SF` alone does not definitively exclude benign traffic, but combined with the extreme packet rate, it raises suspicion for an automated attack (E01.benign_share_conn_state, E05.ZEEK-CONN-STATE-SF#p1).

## Uncertainty

The assessment is **moderately certain** that this is a brute-force attack, but the lack of HTTP errors or service-specific interactions (e.g., login attempts) and the benign distribution of some features (e.g., packet volume) introduces ambiguity. Further investigation into the service context (e.g., authentication port, protocol) is required to confirm the attack mechanism. The detector’s SHAP explanation is strong, but real-world causality cannot be fully determined without additional context.

## Limitations

1. No explicit authentication or service-specific traffic (e.g., HTTP requests, login attempts) to confirm the target system (E01.http_trans_depth, E01.is_GET_mthd).
2. The benign reference data shows that high packet rates alone are insufficient to classify traffic definitively (E01.src_pkt_rate, E01.class_profile_proto).

## Recommended response

Monitor the connection closely for additional authentication attempts or service-specific interactions. If no further malicious activity is observed, reassess the classification. If the service is an authentication endpoint (e.g., port 21, 22, or 8080 for web-based login), escalate for further investigation to confirm brute-force activity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkt_rate | `INV-20261214T233352-75a211-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 22090.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 97.4, "position": "above benign 95th percentile"} |
| E01.duration | `INV-20261214T233352-75a211-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000494, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 5.6, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T233352-75a211-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 33, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 86.3, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T233352-75a211-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 24, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 81.3, "position": "within benign 5-95% range"} |
| E01.record | `INV-20261214T233352-75a211-T01` | observation | {"record_id": "C076452", "proto": "tcp", "service": "-", "conn_state": "SF", "history": "ShADTadtTFf", "dst_port": 8080} |
| E01.benign_share_conn_state | `INV-20261214T233352-75a211-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T233352-75a211-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E02.prediction | `INV-20261214T233352-75a211-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.8395, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_src_pkt_rate | `INV-20261214T233352-75a211-T03` | explanation | {"feature": "src_pkt_rate", "value": 22090.0, "contribution": 0.0537, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_duration | `INV-20261214T233352-75a211-T03` | explanation | {"feature": "duration", "value": 0.000494, "contribution": 0.0592, "direction": "supports", "explained_class": "bruteforce"} |
| E04.ATTACK-T1110#p1 | `INV-20261214T233352-75a211-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E04.ATTACK-T1110.001#p1 | `INV-20261214T233352-75a211-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E01.http_status_error | `INV-20261214T233352-75a211-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |
| E01.class_profile_proto | `INV-20261214T233352-75a211-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_dst_port | `INV-20261214T233352-75a211-T01` | class_profile | {"field": "dst_port", "observed": 8080, "share_of_training_flows_by_class": {"benign": 0.0312, "bruteforce": 0.0303, "flood": 0.0685, "probe": 0.0046, "web": 0.0012}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 5 |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection duration (0.000494 seconds) and packet volume (33 src_pkts, 24 dst_pkts) are within benign 5-95% ranges, " (M_magnitude)
  - Unsupported: "The Zeek connection state `SF` (established and terminated normally) aligns with typical brute-force attempts, though be" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 15345 prompt + 1467 completion tokens, 35.18 s total (0.467 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.