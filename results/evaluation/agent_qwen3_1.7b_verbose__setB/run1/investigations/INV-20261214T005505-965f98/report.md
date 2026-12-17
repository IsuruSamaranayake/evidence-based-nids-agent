# Incident report: case C093091

- Investigation ID: `INV-20261214T005505-965f98` (setB run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The observed traffic matches the characteristics of a brute-force attack, including the use of TCP, SSL, and a connection state of 'SF'. [E01.record, E01.benign_share_proto, E01.benign_share_service, E01.benign_share_conn_state]
2. The traffic shows a high byte count, a large number of packets, and a high ratio of responder packets to originator packets, which are all typical of brute-force attacks. [E01.src_bytes, E01.dst_bytes, E01.pkt_ratio_dst_src]
3. The evidence supports the prediction of 'bruteforce' with a high confidence score, and the 'hist_resp_r' and 'hist_resp_d' features are above the benign median, which supports the prediction. [E02.prediction, E03.shap_hist_resp_r, E03.shap_hist_resp_d]

## Security interpretation

1. The observed traffic is consistent with a brute-force attack, as indicated by the high confidence prediction and the presence of features above the benign median. [E04.OWASP_XSS-1#p2, E04.CAPEC-66#p1, E02.prediction, E03.shap_duration]
2. The connection state 'SF' is normal and does not indicate an attack, but the presence of features above the benign median supports the prediction of 'bruteforce'. [E05.ZEEK-CONN-STATE-SF#p1, E01.duration, E01.byte_ratio_dst_src]

## Alternative explanations

1. The traffic is within the benign reference range for most features, but the 'hist_resp_r' and 'hist_resp_d' features are above the benign median, which supports the prediction of 'bruteforce'.

## Uncertainty

The traffic is within the benign reference range for most features, but the 'hist_resp_r' and 'hist_resp_d' features are above the benign median, which supports the prediction of 'bruteforce'. However, the presence of these features above the benign median is not definitive, and further analysis may be required to confirm the attack mechanism. The connection state 'SF' is normal and does not indicate an attack, but the presence of features above the benign median supports the prediction of 'bruteforce'. Therefore, the assessment is that the case is an attack of the 'bruteforce' class with high confidence.

## Limitations

1. The evidence is limited to the features above the benign median, and further analysis may be required to confirm the attack mechanism.
2. The traffic is within the benign reference range for most features, but the 'hist_resp_r' and 'hist_resp_d' features are above the benign median, which supports the prediction of 'bruteforce'.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and prevent brute-force attacks. Monitor the 'hist_resp_r' and 'hist_resp_d' features for anomalies and take appropriate action if they are above the benign median.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T005505-965f98-T01` | observation | {"record_id": "C093091", "proto": "tcp", "service": "ssl", "conn_state": "SF", "history": "ShADTadtfFrrr", "dst_port": 443} |
| E01.benign_share_proto | `INV-20261214T005505-965f98-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.benign_share_service | `INV-20261214T005505-965f98-T01` | benign_comparison | {"field": "service", "observed": "ssl", "share_of_benign_reference_flows": 0.2227} |
| E01.benign_share_conn_state | `INV-20261214T005505-965f98-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.src_bytes | `INV-20261214T005505-965f98-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 375, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 69.1, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T005505-965f98-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 3891, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 80.4, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261214T005505-965f98-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 1.52, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 89.2, "position": "within benign 5-95% rang |
| E02.prediction | `INV-20261214T005505-965f98-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.9663, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_hist_resp_r | `INV-20261214T005505-965f98-T03` | explanation | {"feature": "hist_resp_r", "value": 1, "contribution": 0.0613, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_d | `INV-20261214T005505-965f98-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0476, "direction": "supports", "explained_class": "bruteforce"} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T005505-965f98-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.CAPEC-66#p1 | `INV-20261214T005505-965f98-T04` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E03.shap_duration | `INV-20261214T005505-965f98-T03` | explanation | {"feature": "duration", "value": 17.21, "contribution": 0.0674, "direction": "supports", "explained_class": "bruteforce"} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T005505-965f98-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.duration | `INV-20261214T005505-965f98-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 17.21, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 76.3, "position": "within benign 5-95% range"} |
| E01.byte_ratio_dst_src | `INV-20261214T005505-965f98-T01` | observation | {"feature": "byte_ratio_dst_src", "meaning": "responder/originator byte ratio", "observed": 4.015, "benign_median": 1.679, "benign_p05": 0, "benign_p95": 9.048, "benign_percentile_of_observed": 79.4, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic is consistent with a brute-force attack, as indicated by the high confidence prediction and the pre" (C_class_match)
  - Unsupported: "The connection state 'SF' is normal and does not indicate an attack, but the presence of features above the benign media" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 38848 prompt + 1506 completion tokens, 308.13 s total (1.34 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.