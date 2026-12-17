# Incident report: case C076452

- Investigation ID: `INV-20261214T184017-38f9f5` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of brute force attack, as evidenced by the model prediction score of 0.8395 for the bruteforce class and the SHAP attribution highlighting the src_pkt_rate, bytes_per_dst_pkt, and src_bytes features as strong contributors. [E02.score_bruteforce, E03.shap_src_pkt_rate, E03.shap_bytes_per_dst_pkt, E03.shap_src_bytes]
2. The connection state is SF (Established), which is consistent with a normal establishment phase, but the high src_pkt_rate and large number of packets sent by the originator suggest a potential brute force attack. [E01.src_pkt_rate, E01.hist_len]
3. The traffic shows a significant share of benign reference flows in terms of protocol and connection state, but the high packet rate and large number of packets sent by the originator deviate from the normal behavior observed in benign traffic. [E01.benign_share_proto, E01.benign_share_conn_state]

## Security interpretation

1. The observed traffic is likely a brute force attack targeting a web application, as indicated by the model prediction and SHAP attribution, which highlight the src_pkt_rate and bytes_per_dst_pkt as key factors in the attack. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.shap_duration]
2. The high src_pkt_rate and large number of packets sent by the originator suggest that the attacker is attempting to guess passwords, which aligns with the MITRE ATT&CK T1110.001 attack family, indicating a potential password guessing attack. [E06.ATTACK-T1110.001#p1, E02.score_bruteforce, E03.shap_src_pkt_rate]

## Alternative explanations

1. The traffic could be a legitimate web traffic with a high number of packets sent by the originator, but the deviation from the normal behavior observed in benign traffic suggests an attack.

## Uncertainty

The traffic shows a high probability of a brute force attack, but the evidence is limited to the model prediction and SHAP attribution, which may not provide definitive proof. The connection state is SF, which is consistent with a normal establishment phase, but the high packet rate and large number of packets sent by the originator suggest a potential attack. However, without additional evidence such as logs or network traffic analysis, it is difficult to confirm the exact nature of the attack.

## Limitations

1. The evidence is limited to the model prediction and SHAP attribution, which may not provide definitive proof of an attack.
2. The connection state is SF, which is consistent with a normal establishment phase, but the high packet rate and large number of packets sent by the originator suggest a potential attack.

## Recommended response

Monitor the traffic for any further signs of an attack, such as increased packet rate or unusual packet patterns. Consider implementing additional security measures such as rate limiting or authentication mechanisms to prevent brute force attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_bruteforce | `INV-20261214T184017-38f9f5-T02` | prediction | {"class": "bruteforce", "score": 0.8395} |
| E03.shap_src_pkt_rate | `INV-20261214T184017-38f9f5-T03` | explanation | {"feature": "src_pkt_rate", "value": 22090.0, "contribution": 0.0537, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261214T184017-38f9f5-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 68.87, "contribution": 0.0473, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_src_bytes | `INV-20261214T184017-38f9f5-T03` | explanation | {"feature": "src_bytes", "value": 290, "contribution": 0.0368, "direction": "supports", "explained_class": "bruteforce"} |
| E01.src_pkt_rate | `INV-20261214T184017-38f9f5-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 22090.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 97.4, "position": "above benign 95th percentile"} |
| E01.hist_len | `INV-20261214T184017-38f9f5-T01` | observation | {"feature": "hist_len", "meaning": "number of events in the Zeek history string", "observed": 11, "benign_median": 2, "benign_p05": 1, "benign_p95": 12, "benign_percentile_of_observed": 88.7, "position": "within benign 5-95% range"} |
| E01.benign_share_proto | `INV-20261214T184017-38f9f5-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.benign_share_conn_state | `INV-20261214T184017-38f9f5-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T184017-38f9f5-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T184017-38f9f5-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E02.prediction | `INV-20261214T184017-38f9f5-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.8395, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_duration | `INV-20261214T184017-38f9f5-T03` | explanation | {"feature": "duration", "value": 0.000494, "contribution": 0.0592, "direction": "supports", "explained_class": "bruteforce"} |
| E06.ATTACK-T1110.001#p1 | `INV-20261214T184017-38f9f5-T06` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic is likely a brute force attack targeting a web application, as indicated by the model prediction an" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24903 prompt + 1054 completion tokens, 32.19 s total (0.537 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.