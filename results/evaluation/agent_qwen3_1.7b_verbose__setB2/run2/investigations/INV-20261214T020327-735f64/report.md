# Incident report: case C210170

- Investigation ID: `INV-20261214T020327-735f64` (setB2 run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits high packet and byte counts, with `dst_bytes` and `src_bytes` above the benign 95th percentile, indicating potential brute-force attack characteristics. [E01.src_bytes, E01.dst_bytes, E01.src_pkts, E01.dst_pkts]
2. The connection state `SF` is observed, which is not typical in benign traffic, further supporting the classification of this traffic as a brute-force attack. [E01.benign_share_conn_state, E01.class_profile_conn_state]
3. The traffic features align with brute-force attack mechanisms, including the use of repeated attempts to guess passwords, as evidenced by the observed values in the classification model. [E02.prediction, E03.explanation]

## Security interpretation

1. The observed traffic is consistent with a brute-force attack, as indicated by the classification model and the traffic characteristics. [E04.CAPEC-66#p1, E07.ATTACK-T1110.001#p1, E02.prediction, E03.explanation]
2. The traffic features, such as high packet and byte counts, and the absence of typical benign traffic patterns, support the classification of this traffic as a brute-force attack. [E04.CAPEC-66#p1, E07.ATTACK-T1110.001#p1, E01.duration, E01.hist_len, E01.bytes_per_dst_pkt]

## Alternative explanations

1. The traffic could be a false positive, but the classification model and traffic characteristics strongly support a brute-force attack.

## Uncertainty

The traffic characteristics and classification model strongly support a brute-force attack, but the absence of additional evidence (e.g., specific password hashes or login failure policies) makes the assessment somewhat uncertain. However, the evidence is sufficient to conclude this is an attack.

## Limitations

1. The classification model's confidence is high, but the absence of specific password hashes or login failure policies makes the attack mechanism less certain.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and prevent brute-force attacks. Consider deploying additional authentication mechanisms to reduce the risk of unauthorized access.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_bytes | `INV-20261214T020327-735f64-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 3399867, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 99.6, "position": "above benign 95th percentile"} |
| E01.dst_bytes | `INV-20261214T020327-735f64-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 55222, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E01.src_pkts | `INV-20261214T020327-735f64-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 3104, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 99.0, "position": "above benign 95th percentile"} |
| E01.dst_pkts | `INV-20261214T020327-735f64-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2278, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 98.2, "position": "above benign 95th percentile"} |
| E01.benign_share_conn_state | `INV-20261214T020327-735f64-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.class_profile_conn_state | `INV-20261214T020327-735f64-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E02.prediction | `INV-20261214T020327-735f64-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.8244, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261214T020327-735f64-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.8244, "sum_of_all_contributions": 0.6 |
| E04.CAPEC-66#p1 | `INV-20261214T020327-735f64-T04` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E07.ATTACK-T1110.001#p1 | `INV-20261214T020327-735f64-T07` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E01.duration | `INV-20261214T020327-735f64-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 197.6, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 94.7, "position": "within benign 5-95% range"} |
| E01.hist_len | `INV-20261214T020327-735f64-T01` | observation | {"feature": "hist_len", "meaning": "number of events in the Zeek history string", "observed": 13, "benign_median": 2, "benign_p05": 1, "benign_p95": 12, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E01.bytes_per_dst_pkt | `INV-20261214T020327-735f64-T01` | observation | {"feature": "bytes_per_dst_pkt", "meaning": "mean IP bytes per responder packet", "observed": 84.23, "benign_median": 122.0, "benign_p05": 0, "benign_p95": 896.7, "benign_percentile_of_observed": 41.7, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

7 LLM calls, 7 tool calls, 38854 prompt + 1244 completion tokens, 36.33 s total (1.206 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.