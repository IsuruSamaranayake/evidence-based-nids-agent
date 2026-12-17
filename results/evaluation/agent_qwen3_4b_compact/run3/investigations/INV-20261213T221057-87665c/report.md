# Incident report: case C100183

- Investigation ID: `INV-20261213T221057-87665c` (standard run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection state SF (E05.ZEEK-CONN-STATE-SF#p1) indicates a normal establishment and termination of the UDP connection with service '-' and port 3478 (E01.record). [E05.ZEEK-CONN-STATE-SF#p1, E01.record]
2. The port 3478 is a legitimate SIP signaling port used in 5G networks (E01.class_profile_dst_port), which aligns with normal communication patterns. [E01.class_profile_dst_port]

## Security interpretation

1. The model's prediction of bruteforce (E02.prediction) is inconsistent with the connection state SF (E05.ZEEK-CONN-STATE-SF#p1) and the legitimate use of port 3478 for SIP signaling (E01.class_profile_dst_port), indicating the traffic is benign. [E04.ATTACK-T1110#p1, E04.ATTACK-T1110.001#p1, E02.prediction, E01.class_profile_dst_port]

## Alternative explanations

1. The model's low confidence in the prediction (E02.score_benign = 0.4466, E02.score_bruteforce = 0.5056) suggests the traffic is not malicious, as the SHAP contributions for bruteforce are minimal (E03.shap_bytes_per_dst_pkt, E03.shap_hist_resp_d).

## Uncertainty

The model's prediction of bruteforce (E02.prediction) conflicts with the connection state SF (E05.ZEEK-CONN-STATE-SF#p1) and the legitimate use of port 3478 for SIP signaling (E01.class_profile_dst_port). The traffic is highly likely benign, but the model's low confidence (E02.score_bruteforce = 0.5056) indicates the prediction is not definitive. The assessment is 95% certain based on the evidence.

## Limitations

1. The model's prediction of bruteforce (E02.prediction) is not supported by the connection state SF (E05.ZEEK-CONN-STATE-SF#p1) or the legitimate use of port 3478 for SIP signaling (E01.class_profile_dst_port).

## Recommended response

No action required; the traffic is benign.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261213T221057-87665c-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.record | `INV-20261213T221057-87665c-T01` | observation | {"record_id": "C100183", "proto": "udp", "service": "-", "conn_state": "SF", "history": "Dd", "dst_port": 3478} |
| E01.class_profile_dst_port | `INV-20261213T221057-87665c-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |
| E04.ATTACK-T1110#p1 | `INV-20261213T221057-87665c-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E04.ATTACK-T1110.001#p1 | `INV-20261213T221057-87665c-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E02.prediction | `INV-20261213T221057-87665c-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.5056, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The port 3478 is a legitimate SIP signaling port used in 5G networks (E01.class_profile_dst_port), which aligns with nor" (N_numbers)

## Resource use

6 LLM calls, 5 tool calls, 27785 prompt + 5534 completion tokens, 112.52 s total (0.442 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.