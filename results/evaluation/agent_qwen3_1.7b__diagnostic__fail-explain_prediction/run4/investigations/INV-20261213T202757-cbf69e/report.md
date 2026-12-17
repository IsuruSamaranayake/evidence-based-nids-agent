# Incident report: case C214350

- Investigation ID: `INV-20261213T202757-cbf69e` (diagnostic run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **incomplete** (required evidence unavailable: ['explain_prediction'])

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits characteristics consistent with a brute force attack, as evidenced by the prediction model (score 1.0) and the class profile analysis. [E02.prediction, E01.class_profile_proto]
2. The connection state is SF (Established), which is consistent with a brute force attack, as indicated by the Zeek connection state information and the prediction model. [E05.ZEEK-CONN-STATE-SF#p1, E02.prediction]

## Security interpretation

1. The observed traffic is consistent with a brute force attack, as indicated by the prediction model and the class profile analysis. The high score from the prediction model and the presence of the bruteforce class in the class profile support this interpretation. [E04.OWASP_XSS-1#p2, E04.CAPEC-66#p1, E02.prediction, E01.class_profile_proto]

## Alternative explanations

1. The traffic could be a legitimate FTP session with a high packet ratio, but the detection model predicts a bruteforce attack, indicating a potential security threat.
2. The traffic could be a legitimate FTP session with a high packet ratio, but the detection model predicts a bruteforce attack, indicating a potential security threat.

## Uncertainty

The traffic shows characteristics consistent with a brute force attack, but the evidence is limited to the prediction model and class profile analysis. The prediction model is not a calibrated probability of attack, and the evidence is not fully available. Therefore, the assessment is uncertain but leans towards an attack.

## Limitations

1. The prediction model is not a calibrated probability of attack, and the evidence is not fully available.
2. The evidence is limited to the prediction model and class profile analysis, which may not provide a complete picture of the traffic.

## Recommended response

Implement additional monitoring and analysis to confirm the nature of the traffic. Consider deploying additional detection mechanisms to identify and mitigate potential brute force attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261213T202757-cbf69e-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 1.0, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.class_profile_proto | `INV-20261213T202757-cbf69e-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261213T202757-cbf69e-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.OWASP_XSS-1#p2 | `INV-20261213T202757-cbf69e-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.CAPEC-66#p1 | `INV-20261213T202757-cbf69e-T04` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': False, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 3, unsupported: 2 (rate 0.6667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is SF (Established), which is consistent with a brute force attack, as indicated by the Zeek connec" (C_class_match)
  - Unsupported: "The observed traffic is consistent with a brute force attack, as indicated by the prediction model and the class profile" (C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 26387 prompt + 1525 completion tokens, 36.97 s total (0.047 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.