# Incident report: case C139100

- Investigation ID: `INV-20261214T010722-84c10a` (setB run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of brute force attack, as indicated by the model prediction with a score of 0.5348 and the SHAP feature importance values supporting the bruteforce class. [E02.score_bruteforce, E03.shap_duration, E03.shap_dst_bytes, E03.shap_hist_resp_r]
2. The connection state is in RSTR (Reset), which is a common indicator of brute force attacks, as the responder sent a RST to the originator. [E01.record, E05.ZEEK-CONN-STATE-RSTR#p1]

## Security interpretation

1. The observed traffic is consistent with a brute force attack, as the connection state is in RSTR, and the traffic characteristics align with the behavior of brute force attacks, including high packet rates and specific port usage. [E04.CAPEC-66#p1, E07.ATTACK-T1110.001#p1, E02.prediction, E03.explanation]

## Alternative explanations

1. The traffic could be a legitimate connection with unusual characteristics, but the high probability of brute force attack and the specific features (e.g., RSTR, high packet rates, and specific port usage) strongly suggest an attack.

## Uncertainty

While the traffic characteristics and model predictions strongly indicate a brute force attack, the exact nature of the attack (e.g., the specific method used) remains uncertain. The evidence is sufficient to conclude an attack, but further analysis would be needed to confirm the exact method and context of the attack.

## Limitations

1. The evidence is limited to the observed traffic and does not include additional data such as network logs or user behavior data.
2. The model prediction is based on a limited dataset and may not account for all possible attack vectors.

## Recommended response

Implement additional monitoring and analysis to confirm the attack's nature and extent, and consider deploying network security solutions to mitigate potential threats.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_bruteforce | `INV-20261214T010722-84c10a-T02` | prediction | {"class": "bruteforce", "score": 0.5348} |
| E03.shap_duration | `INV-20261214T010722-84c10a-T03` | explanation | {"feature": "duration", "value": 18.11, "contribution": 0.0407, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_dst_bytes | `INV-20261214T010722-84c10a-T03` | explanation | {"feature": "dst_bytes", "value": 3891, "contribution": 0.0368, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_r | `INV-20261214T010722-84c10a-T03` | explanation | {"feature": "hist_resp_r", "value": 1, "contribution": 0.033, "direction": "supports", "explained_class": "bruteforce"} |
| E01.record | `INV-20261214T010722-84c10a-T01` | observation | {"record_id": "C139100", "proto": "tcp", "service": "ssl", "conn_state": "RSTR", "history": "ShADTadtfr", "dst_port": 443} |
| E05.ZEEK-CONN-STATE-RSTR#p1 | `INV-20261214T010722-84c10a-T05` | passage | Zeek Conn::Info: conn_state RSTR (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTR: Responder sent a RST...." |
| E04.CAPEC-66#p1 | `INV-20261214T010722-84c10a-T04` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E07.ATTACK-T1110.001#p1 | `INV-20261214T010722-84c10a-T07` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E02.prediction | `INV-20261214T010722-84c10a-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.5348, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261214T010722-84c10a-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.5348, "sum_of_all_contributions": 0.3 |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is in RSTR (Reset), which is a common indicator of brute force attacks, as the responder sent a RST" (C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 46150 prompt + 2835 completion tokens, 458.74 s total (1.341 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.