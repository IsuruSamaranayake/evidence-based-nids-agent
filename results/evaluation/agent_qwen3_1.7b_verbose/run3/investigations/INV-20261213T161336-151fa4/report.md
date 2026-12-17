# Incident report: case C163795

- Investigation ID: `INV-20261213T161336-151fa4` (standard run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits characteristics of a brute-force attack, including UDP to DNS communication, short duration, and high packet rate, as supported by evidence E01.class_profile_proto and E01.class_profile_conn_state. [E01.class_profile_proto, E01.class_profile_conn_state]
2. The traffic profile aligns with the behavior described in the retrieved knowledge, including the use of brute-force techniques to guess login credentials, as supported by evidence E01.class_profile_proto and E01.class_profile_service. [E01.class_profile_proto, E01.class_profile_service]

## Security interpretation

1. The traffic is likely a brute-force attack, as the model predicts bruteforce with a high score (0.7214) and the traffic profile matches the characteristics of brute-force attacks, as supported by evidence E02.prediction and E03.explanation. [E04.CAPEC-66#p1, E07.ATTACK-T1110.001#p1, E02.prediction, E03.explanation]
2. The traffic is not definitively classified as an attack due to the presence of benign reference ranges for some features, as supported by evidence E01.duration and E01.bytes_per_src_pkt. [E05.ZEEK-CONN-STATE-SF#p1, E05.ZEEK-CONN-STATE-REJ#p1, E01.duration, E01.bytes_per_src_pkt]

## Alternative explanations

1. The traffic could be a legitimate DNS query with a high packet rate, as supported by evidence E01.src_pkts and E01.src_pkt_rate.
2. The traffic could be a legitimate DNS query with a high packet rate and a short duration, as supported by evidence E01.duration and E01.src_pkts.

## Uncertainty

The traffic is likely a brute-force attack, but the evidence is not conclusive enough to definitively prove it. The model's prediction is strong, but the evidence is within the benign reference range for some features, and there is no clear evidence of a reply from the server or other attack mechanisms. The traffic profile aligns with the behavior described in the retrieved knowledge, but the evidence is not sufficient to confirm the attack class.

## Limitations

1. The evidence is not conclusive enough to definitively prove that the traffic is an attack.
2. The traffic could be a legitimate DNS query with a high packet rate, as supported by evidence E01.src_pkts and E01.src_pkt_rate.

## Recommended response

Further analysis is recommended to confirm the traffic is an attack. This includes checking for a reply from the server, analyzing the traffic in more detail, and looking for other attack mechanisms.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_proto | `INV-20261213T161336-151fa4-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.class_profile_conn_state | `INV-20261213T161336-151fa4-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.class_profile_service | `INV-20261213T161336-151fa4-T01` | class_profile | {"field": "service", "observed": "dns", "share_of_training_flows_by_class": {"benign": 0.3994, "bruteforce": 0.152, "flood": 0.0285, "probe": 0.0088, "web": 0.0069}} |
| E04.CAPEC-66#p1 | `INV-20261213T161336-151fa4-T04` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E07.ATTACK-T1110.001#p1 | `INV-20261213T161336-151fa4-T07` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E02.prediction | `INV-20261213T161336-151fa4-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.7214, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261213T161336-151fa4-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.7214, "sum_of_all_contributions": 0.5 |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261213T161336-151fa4-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261213T161336-151fa4-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.duration | `INV-20261213T161336-151fa4-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.0023, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 7.8, "position": "within benign 5-95% range"} |
| E01.bytes_per_src_pkt | `INV-20261213T161336-151fa4-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 81.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 64.6, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

7 LLM calls, 7 tool calls, 38357 prompt + 1290 completion tokens, 36.61 s total (0.866 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.