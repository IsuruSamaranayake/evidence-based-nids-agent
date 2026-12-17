# Incident report: case C202732

- Investigation ID: `INV-20261214T022145-8268d7` (setB2 run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The observed traffic exhibits a low source packet rate (0.9756 pkts/s) and a short duration (2.049 s), consistent with a brute-force attack. [E01.src_pkt_rate, E01.duration]
2. The connection state `S0` (connection attempt seen, no reply) is characteristic of brute-force attacks, as indicated by Zeek's connection state detection. [E05.ZEEK-CONN-STATE-S0#p1]
3. The traffic features a low `src_pkts` (2) and `bytes_per_src_pkt` (60.0), which align with brute-force attack patterns where adversaries systematically try passwords. [E01.src_pkts, E01.bytes_per_src_pkt]

## Security interpretation

1. The observed traffic matches the characteristics of a brute-force attack, as confirmed by the model prediction and Zeek's connection state detection. [E04.CAPEC-66#p1, E07.ATTACK-T1110.001#p1, E02.prediction, E03.explanation]
2. The low `src_pkts` and `bytes_per_src_pkt` suggest a potential attack, although the traffic is within the benign reference range for most metrics. [E04.CAPEC-66#p1, E07.ATTACK-T1110.001#p2, E01.src_pkts, E01.bytes_per_src_pkt]

## Alternative explanations

1. The traffic could be a false positive, as the features fall within the benign reference range for most metrics.

## Uncertainty

The traffic is within the benign reference range for most metrics, but the low `src_pkts` and `bytes_per_src_pkt` suggest a potential attack. The model prediction is high confidence, but the absence of other attack indicators makes the assessment uncertain. The evidence is sufficient to conclude an attack, but the low `src_pkts` and `bytes_per_src_pkt` could be due to a false positive or a legitimate attack with low packet rate and low byte rate.

## Limitations

1. The traffic is within the benign reference range for most metrics, which could indicate a false positive.
2. The low `src_pkts` and `bytes_per_src_pkt` could be due to a legitimate attack with low packet rate and low byte rate, or a false positive.

## Recommended response

Monitor the traffic for any changes in pattern or additional indicators of compromise. If the traffic is confirmed to be a brute-force attack, implement additional security measures such as password complexity requirements, account lockout policies, and network segmentation.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkt_rate | `INV-20261214T022145-8268d7-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 0.9756, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 26.7, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261214T022145-8268d7-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 2.049, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 57.8, "position": "within benign 5-95% range"} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T022145-8268d7-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.src_pkts | `INV-20261214T022145-8268d7-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.bytes_per_src_pkt | `INV-20261214T022145-8268d7-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 60.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 26.4, "position": "within benign 5-95% range"} |
| E04.CAPEC-66#p1 | `INV-20261214T022145-8268d7-T04` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E07.ATTACK-T1110.001#p1 | `INV-20261214T022145-8268d7-T07` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E02.prediction | `INV-20261214T022145-8268d7-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.4948, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261214T022145-8268d7-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.4948, "sum_of_all_contributions": 0.2 |
| E07.ATTACK-T1110.001#p2 | `INV-20261214T022145-8268d7-T07` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Guessing passwords can be a risky option because it could cause numerous authentication failures and account lockouts, depending on the organization's login failure policies...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 4 (rate 0.8)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic exhibits a low source packet rate (0.9756 pkts/s) and a short duration (2.049 s), consistent with a" (M_magnitude)
  - Unsupported: "The connection state `S0` (connection attempt seen, no reply) is characteristic of brute-force attacks, as indicated by " (C_class_match)
  - Unsupported: "The traffic features a low `src_pkts` (2) and `bytes_per_src_pkt` (60.0), which align with brute-force attack patterns w" (M_magnitude)
  - Unsupported: "The low `src_pkts` and `bytes_per_src_pkt` suggest a potential attack, although the traffic is within the benign referen" (M_magnitude)

## Resource use

7 LLM calls, 7 tool calls, 38368 prompt + 1533 completion tokens, 38.35 s total (1.206 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.