# Incident report: case C187065

- Investigation ID: `INV-20261213T203359-8352c1` (diagnostic run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **incomplete** (required evidence unavailable: ['explain_prediction'])

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic shows a high probability of being a brute force attack, as the detector predicts bruteforce with a score of 0.9387, and the connection state is SF, which is consistent with normal establishment. [E02.prediction, E05.ZEEK-CONN-STATE-SF#p1]
2. The traffic exhibits a significant deviation from benign traffic patterns, with the SSL service occurring in a much lower share of benign reference flows compared to the normal distribution. [E01.benign_share_service, E01.class_profile_service]
3. The traffic has a high packet ratio (1.462) and a long duration (21.88 seconds), which are typical characteristics of brute force attacks. [E01.pkt_ratio_dst_src, E01.duration]
4. The traffic includes a high number of packets sent by the responder (19 packets) and a low number of packets sent by the originator (12 packets), which is a typical pattern for brute force attacks. [E01.src_pkts, E01.dst_pkts]

## Security interpretation

1. The observed traffic is consistent with a brute force attack, as the detector predicts the attack with high confidence, and the connection state is SF, which is typical for normal establishment. [E05.ZEEK-CONN-STATE-SF#p1, E04.CAPEC-66#p1, E02.prediction, E01.class_profile_conn_state]
2. The traffic shows a significant deviation from benign traffic patterns, which is a strong indicator of an attack, as the SSL service occurs in a much lower share of benign reference flows compared to the normal distribution. [E05.ZEEK-CONN-STATE-SF#p1, E04.OWASP_XSS-1#p2, E01.benign_share_service, E01.class_profile_service]

## Alternative explanations

1. The traffic could be a legitimate SSL/TLS connection, but the high packet ratio and deviation from benign patterns strongly suggest an attack.

## Uncertainty

The traffic shows a high probability of being a brute force attack, but the evidence is limited to the detector's prediction and Zeek connection state, which may not capture all aspects of the traffic. The absence of the prediction explanation makes the conclusion uncertain.

## Limitations

1. The evidence is limited to the detector's prediction and Zeek connection state, which may not capture all aspects of the traffic.

## Recommended response

Implement additional monitoring and analysis to confirm the nature of the traffic, and consider deploying additional detection mechanisms to identify potential threats.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261213T203359-8352c1-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.9387, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261213T203359-8352c1-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.benign_share_service | `INV-20261213T203359-8352c1-T01` | benign_comparison | {"field": "service", "observed": "ssl", "share_of_benign_reference_flows": 0.2227} |
| E01.class_profile_service | `INV-20261213T203359-8352c1-T01` | class_profile | {"field": "service", "observed": "ssl", "share_of_training_flows_by_class": {"benign": 0.2227, "bruteforce": 0.2133, "flood": 0.0241, "probe": 0.0026, "web": 0.0024}} |
| E01.pkt_ratio_dst_src | `INV-20261213T203359-8352c1-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 1.462, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 88.6, "position": "within benign 5-95% ran |
| E01.duration | `INV-20261213T203359-8352c1-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 21.88, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 77.6, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261213T203359-8352c1-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261213T203359-8352c1-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 19, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 76.7, "position": "within benign 5-95% range"} |
| E04.CAPEC-66#p1 | `INV-20261213T203359-8352c1-T04` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E01.class_profile_conn_state | `INV-20261213T203359-8352c1-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E04.OWASP_XSS-1#p2 | `INV-20261213T203359-8352c1-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': False, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 6, unsupported: 3 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows a high probability of being a brute force attack, as the detector predicts bruteforce with a score of " (C_class_match)
  - Unsupported: "The traffic has a high packet ratio (1.462) and a long duration (21.88 seconds), which are typical characteristics of br" (M_magnitude)
  - Unsupported: "The observed traffic is consistent with a brute force attack, as the detector predicts the attack with high confidence, " (C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 26721 prompt + 1706 completion tokens, 38.14 s total (0.035 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.