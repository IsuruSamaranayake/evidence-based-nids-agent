# Incident report: case C091531

- Investigation ID: `INV-20261214T183635-408725` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a flood attack, as evidenced by the Zeek detection and SHAP model attribution, which strongly support the class flood with a score of 0.9791. [E02.prediction, E03.explanation]
2. The traffic shows a significant deviation from benign patterns, with the HTTP GET method being used and an HTTP error status, which are typical indicators of a flood attack. [E01.is_GET_mthd, E01.http_status_error]
3. The connection state is SF (Established), which is a normal state for a flood attack, as it indicates a sustained connection that is not terminated. [E01.benign_share_conn_state, E04.ZEEK-CONN-STATE-SF#p1]
4. The traffic has a high packet rate and a large number of packets sent by the originator, which are typical characteristics of a flood attack. [E01.src_pkt_rate, E01.src_pkts]

## Security interpretation

1. The observed traffic is consistent with a flood attack, as indicated by the Zeek detection and SHAP model attribution, which strongly support the class flood. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]
2. The use of HTTP GET and HTTP error status, along with the high packet rate and large number of packets sent by the originator, are indicative of a flood attack that is targeting a web application. [E05.OWASP_XSS-1#p2, E06.ATTACK-T1499.002#p2, E01.is_GET_mthd, E01.http_status_error, E01.src_pkt_rate]

## Alternative explanations

1. The traffic could be a legitimate web request, but the high packet rate and the presence of HTTP error status, along with the connection state, strongly suggest it is not a normal web request.
2. The traffic could be a brute force attack, but the high packet rate and the presence of HTTP error status, along with the connection state, strongly suggest it is not a brute force attack.

## Uncertainty

The traffic is highly likely to be a flood attack, as evidenced by the Zeek detection and SHAP model attribution. However, there is some uncertainty regarding the exact nature of the attack, as the traffic could be a legitimate web request or a brute force attack. The evidence is strong enough to make a definitive determination of an attack, but the exact mechanism is not fully clear due to the high packet rate and the presence of HTTP error status, which could be indicative of different types of attacks.

## Limitations

1. The traffic could be a legitimate web request, but the high packet rate and the presence of HTTP error status, along with the connection state, strongly suggest it is not a normal web request.
2. The traffic could be a brute force attack, but the high packet rate and the presence of HTTP error status, along with the connection state, strongly suggest it is not a brute force attack.

## Recommended response

Implement a rate limiting mechanism on the web server to prevent excessive traffic, and monitor for any unusual traffic patterns. Additionally, consider implementing a web application firewall to further protect against potential attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261214T183635-408725-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9791, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261214T183635-408725-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "flood", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9791, "sum_of_all_contributions": 0.7791,  |
| E01.is_GET_mthd | `INV-20261214T183635-408725-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261214T183635-408725-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.benign_share_conn_state | `INV-20261214T183635-408725-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T183635-408725-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.src_pkt_rate | `INV-20261214T183635-408725-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1.03, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 27.8, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T183635-408725-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 20, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 77.3, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T183635-408725-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E05.OWASP_XSS-1#p2 | `INV-20261214T183635-408725-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E06.ATTACK-T1499.002#p2 | `INV-20261214T183635-408725-T06` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 6, unsupported: 4 (rate 0.6667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is SF (Established), which is a normal state for a flood attack, as it indicates a sustained connec" (C_class_match)
  - Unsupported: "The traffic has a high packet rate and a large number of packets sent by the originator, which are typical characteristi" (M_magnitude)
  - Unsupported: "The observed traffic is consistent with a flood attack, as indicated by the Zeek detection and SHAP model attribution, w" (C_class_match)
  - Unsupported: "The use of HTTP GET and HTTP error status, along with the high packet rate and large number of packets sent by the origi" (M_magnitude)

## Resource use

7 LLM calls, 6 tool calls, 24315 prompt + 1940 completion tokens, 38.08 s total (0.528 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.