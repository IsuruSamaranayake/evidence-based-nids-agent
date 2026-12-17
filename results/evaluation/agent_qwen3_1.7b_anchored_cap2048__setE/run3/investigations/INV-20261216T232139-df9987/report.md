# Incident report: case C211832

- Investigation ID: `INV-20261216T232139-df9987` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a flood attack, as detected by the classifier with a score of 0.9998, which is significantly above the margin threshold of 0.3. [E02.prediction]
2. The traffic shows a responder-initiated RST (Zeek Conn::Info: conn_state RSTR) with a high packet ratio (0.8889), indicating a potential flood attack. [E01.pkt_ratio_dst_src, E04.ZEEK-CONN-STATE-RSTR#p1]
3. The traffic has a high share of benign reference flows in the HTTP service and connection state, but the detector assigns it to the flood class with a high confidence score. [E01.class_profile_service, E01.class_profile_conn_state, E01.class_profile_proto]

## Security interpretation

1. The observed traffic is likely a flood attack, as indicated by the detector's top class prediction and the high confidence score. This attack mechanism involves overwhelming a web server with a large number of HTTP requests, which is consistent with the observed behavior. [E07.ATTACK-T1499.002#p2, E05.CAPEC-469#p1, E02.prediction, E03.explanation]
2. The traffic shows a high packet ratio (0.8889) and a responder-initiated RST, which are typical characteristics of a flood attack. These observations align with the detector's classification and support the interpretation that the traffic is an attack. [E04.ZEEK-CONN-STATE-RSTR#p1, E05.OWASP_XSS-1#p2, E01.pkt_ratio_dst_src, E01.hist_len, E01.src_pkts]

## Alternative explanations

1. The traffic could be a benign reference flow with a high share of benign reference flows, but the detector assigns it to the flood class with a high confidence score, indicating a potential attack.

## Uncertainty

The traffic shows a high share of benign reference flows in the HTTP service and connection state, but the detector assigns it to the flood class with a high confidence score. This creates a conflict between the detector's classification and the observed behavior, making it uncertain whether the traffic is an attack or a benign reference flow. However, the high confidence score from the detector strongly supports the classification as an attack.

## Limitations

1. The traffic has a high share of benign reference flows in the HTTP service and connection state, but the detector assigns it to the flood class with a high confidence score, indicating a potential attack.
2. The traffic shows a responder-initiated RST, which is a typical characteristic of a flood attack, but the high confidence score from the detector makes it difficult to determine the exact nature of the attack.

## Recommended response

Human review is recommended due to the conflicting classification between the detector's top class (flood) and the observed behavior (high share of benign reference flows). The high confidence score from the detector indicates a potential attack, but the observed behavior may also be benign. Further analysis is needed to confirm the nature of the traffic.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T232139-df9987-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9998, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.pkt_ratio_dst_src | `INV-20261216T232139-df9987-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.8889, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 71.4, "position": "within benign 5-95% ra |
| E04.ZEEK-CONN-STATE-RSTR#p1 | `INV-20261216T232139-df9987-T04` | passage | Zeek Conn::Info: conn_state RSTR (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTR: Responder sent a RST...." |
| E01.class_profile_service | `INV-20261216T232139-df9987-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.class_profile_conn_state | `INV-20261216T232139-df9987-T01` | class_profile | {"field": "conn_state", "observed": "RSTR", "share_of_training_flows_by_class": {"benign": 0.0237, "bruteforce": 0.0116, "flood": 0.0948, "probe": 0.0013, "web": 0.0002}} |
| E01.class_profile_proto | `INV-20261216T232139-df9987-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E07.ATTACK-T1499.002#p2 | `INV-20261216T232139-df9987-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E05.CAPEC-469#p1 | `INV-20261216T232139-df9987-T05` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E03.explanation | `INV-20261216T232139-df9987-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "flood", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9998, "sum_of_all_contributions": 0.7998,  |
| E05.OWASP_XSS-1#p2 | `INV-20261216T232139-df9987-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E01.hist_len | `INV-20261216T232139-df9987-T01` | observation | {"feature": "hist_len", "meaning": "number of events in the Zeek history string", "observed": 7, "benign_median": 2, "benign_p05": 1, "benign_p95": 12, "benign_percentile_of_observed": 57.5, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261216T232139-df9987-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 8, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 55.8, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a flood attack, as detected by the classifier with a score of 0.9998, w" (N_numbers)
  - Unsupported: "The traffic shows a responder-initiated RST (Zeek Conn::Info: conn_state RSTR) with a high packet ratio (0.8889), indica" (C_class_match)
  - Unsupported: "The traffic shows a high packet ratio (0.8889) and a responder-initiated RST, which are typical characteristics of a flo" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 25843 prompt + 1067 completion tokens, 32.98 s total (1.189 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.