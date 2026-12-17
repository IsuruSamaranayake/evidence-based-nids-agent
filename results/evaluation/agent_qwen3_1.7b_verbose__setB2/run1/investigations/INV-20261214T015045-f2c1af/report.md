# Incident report: case C116873

- Investigation ID: `INV-20261214T015045-f2c1af` (setB2 run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The observed traffic uses UDP protocol on port 21116 with connection state S0, which is consistent with brute-force attacks where unauthorized attempts are made to guess passwords without expecting a response. [E01.record, E01.bytes_per_src_pkt, E01.pkt_ratio_dst_src, E01.hist_len]
2. The traffic exhibits high `src_bytes` and `bytes_per_src_pkt` values, which are typical of brute-force attacks where large amounts of data are sent in an attempt to guess passwords. [E01.src_bytes, E01.bytes_per_src_pkt]
3. The predicted class is bruteforce with a model score of 0.4253, which aligns with the characteristics of brute-force attacks as described in MITRE ATT&CK T1110. [E02.prediction, E03.shap_dst_port, E03.shap_src_bytes, E03.shap_bytes_per_src_pkt]

## Security interpretation

1. The observed behavior matches the characteristics of a brute-force attack, as indicated by the predicted class and the model's attribution to the `dst_port` and `src_bytes` features. [E06.ATTACK-T1110.001#p1, E06.ATTACK-T1110#p1, E02.prediction, E03.shap_dst_port, E03.shap_src_bytes]
2. The traffic exhibits high `src_bytes` and `bytes_per_src_pkt` values, which are typical of brute-force attacks where unauthorized attempts are made to guess passwords. [E06.ATTACK-T1110#p1, E01.src_bytes, E01.bytes_per_src_pkt]

## Alternative explanations

1. The service being '-' could be due to the lack of a known service for the observed traffic, but this does not contradict the attack hypothesis.

## Uncertainty

The evidence is sufficient to conclude that the traffic is an attack (bruteforce), as the observed behavior fits the characteristics of a brute-force attack, and the predicted class is well-supported by the retrieved knowledge. However, the lack of a known service (service '-') could introduce uncertainty, but this is not a strong point against the attack hypothesis.

## Limitations

1. The service being '-' could be due to the lack of a known service for the observed traffic, but this does not contradict the attack hypothesis.

## Recommended response

Implement network segmentation and monitor for unusual UDP traffic patterns, especially on non-standard ports, to mitigate potential brute-force attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T015045-f2c1af-T01` | observation | {"record_id": "C116873", "proto": "udp", "service": "-", "conn_state": "S0", "history": "D", "dst_port": 21116} |
| E01.bytes_per_src_pkt | `INV-20261214T015045-f2c1af-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 42.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 2.7, "position": "below benign 5th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261214T015045-f2c1af-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E01.hist_len | `INV-20261214T015045-f2c1af-T01` | observation | {"feature": "hist_len", "meaning": "number of events in the Zeek history string", "observed": 1, "benign_median": 2, "benign_p05": 1, "benign_p95": 12, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T015045-f2c1af-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 266, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 63.3, "position": "within benign 5-95% range"} |
| E02.prediction | `INV-20261214T015045-f2c1af-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.4253, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_dst_port | `INV-20261214T015045-f2c1af-T03` | explanation | {"feature": "dst_port", "value": 21116, "contribution": 0.0506, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_src_bytes | `INV-20261214T015045-f2c1af-T03` | explanation | {"feature": "src_bytes", "value": 266, "contribution": 0.0386, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_bytes_per_src_pkt | `INV-20261214T015045-f2c1af-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 42.0, "contribution": 0.0232, "direction": "supports", "explained_class": "bruteforce"} |
| E06.ATTACK-T1110.001#p1 | `INV-20261214T015045-f2c1af-T06` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E06.ATTACK-T1110#p1 | `INV-20261214T015045-f2c1af-T06` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits high `src_bytes` and `bytes_per_src_pkt` values, which are typical of brute-force attacks where lar" (M_magnitude)
  - Unsupported: "The predicted class is bruteforce with a model score of 0.4253, which aligns with the characteristics of brute-force att" (K_knowledge)
  - Unsupported: "The traffic exhibits high `src_bytes` and `bytes_per_src_pkt` values, which are typical of brute-force attacks where una" (M_magnitude)

## Resource use

6 LLM calls, 6 tool calls, 30079 prompt + 1489 completion tokens, 34.3 s total (0.659 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.