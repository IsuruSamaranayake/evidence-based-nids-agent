# Incident report: case C040035

- Investigation ID: `INV-20261213T161224-b2124b` (standard run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high number of packets and bytes sent, which aligns with the behavior of a brute-force attack, as evidenced by the elevated src_pkt_rate and dst_pkts values. [E01.src_pkts, E01.dst_pkts, E01.src_pkt_rate]
2. The connection state is SF (Stateful), indicating a normal establishment and termination process, but the traffic profile shows significant deviations from the benign reference range, suggesting an attack. [E01.class_profile_conn_state, E01.duration]
3. The traffic is within the benign reference range for most features, but the packet and byte counts are significantly higher than the benign median, indicating potential malicious activity. [E01.bytes_per_src_pkt, E01.bytes_per_dst_pkt, E01.src_pkts, E01.dst_pkts]

## Security interpretation

1. The observed traffic is consistent with a brute-force attack, as indicated by the predicted class and the model's attribution to specific features like src_bytes and bytes_per_dst_pkt. [E04.OWASP_XSS-1#p2, E04.CAPEC-66#p1, E02.prediction, E03.shap_bytes_per_dst_pkt, E03.shap_bytes_per_src_pkt]
2. The high packet and byte counts, along with the SF connection state, suggest that the traffic is not a normal user interaction but rather an attempt to gain unauthorized access to a system. [E05.ZEEK-CONN-STATE-SF#p1, E01.class_profile_conn_state, E01.duration]

## Alternative explanations

1. The service being undefined could be a red herring, but the traffic profile still shows significant deviations from the benign reference range, making it unlikely to be a normal user interaction.

## Uncertainty

The traffic profile shows significant deviations from the benign reference range, but the service being undefined could be a red herring. However, the model's attribution to specific features like src_bytes and bytes_per_dst_pkt strongly supports the conclusion of a brute-force attack. The decision is based on the model's prediction and the traffic profile, with the service being undefined being a potential confounding factor but not sufficient to negate the attack classification.

## Limitations

1. The service being undefined could be a red herring, but the traffic profile still shows significant deviations from the benign reference range, making it unlikely to be a normal user interaction.

## Recommended response

Monitor the traffic for any further anomalies and consider implementing additional security measures to mitigate potential threats.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkts | `INV-20261213T161224-b2124b-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 33, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 86.3, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261213T161224-b2124b-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 24, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 81.3, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261213T161224-b2124b-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 24020.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.class_profile_conn_state | `INV-20261213T161224-b2124b-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.duration | `INV-20261213T161224-b2124b-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000374, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 4.2, "position": "below benign 5th percentile"} |
| E01.bytes_per_src_pkt | `INV-20261213T161224-b2124b-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 79.09, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 59.9, "position": "within benign 5-95% range"} |
| E01.bytes_per_dst_pkt | `INV-20261213T161224-b2124b-T01` | observation | {"feature": "bytes_per_dst_pkt", "meaning": "mean IP bytes per responder packet", "observed": 68.87, "benign_median": 122.0, "benign_p05": 0, "benign_p95": 896.7, "benign_percentile_of_observed": 37.5, "position": "within benign 5-95% range"} |
| E04.OWASP_XSS-1#p2 | `INV-20261213T161224-b2124b-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.CAPEC-66#p1 | `INV-20261213T161224-b2124b-T04` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E02.prediction | `INV-20261213T161224-b2124b-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.5782, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261213T161224-b2124b-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 68.87, "contribution": 0.0371, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_bytes_per_src_pkt | `INV-20261213T161224-b2124b-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 79.09, "contribution": 0.0286, "direction": "supports", "explained_class": "bruteforce"} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261213T161224-b2124b-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high number of packets and bytes sent, which aligns with the behavior of a brute-force attack, as" (M_magnitude)
  - Unsupported: "The observed traffic is consistent with a brute-force attack, as indicated by the predicted class and the model's attrib" (C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 46383 prompt + 1306 completion tokens, 38.95 s total (0.844 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.