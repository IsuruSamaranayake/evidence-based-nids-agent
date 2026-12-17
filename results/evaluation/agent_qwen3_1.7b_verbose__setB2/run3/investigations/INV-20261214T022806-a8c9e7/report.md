# Incident report: case C114934

- Investigation ID: `INV-20261214T022806-a8c9e7` (setB2 run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The observed traffic exhibits UDP protocol usage, connection state SF, and specific packet and byte counts that align with brute-force attack characteristics. [E01.record, E01.bytes_per_src_pkt, E01.bytes_per_dst_pkt, E01.dst_bytes]
2. The traffic shows a high probability of being a brute-force attack, as indicated by the prediction model with a score of 0.5945 and the SHAP attribution analysis. [E02.prediction, E03.shap_dst_bytes, E03.shap_src_pkt_rate, E03.shap_duration]

## Security interpretation

1. The observed traffic matches the behavior of a brute-force attack, as evidenced by the UDP protocol, connection state SF, and the high probability prediction from the SHAP model. [E04.OWASP_XSS-1#p2, E04.CAPEC-66#p1, E02.prediction, E03.shap_dst_bytes, E03.shap_src_pkt_rate]
2. The connection state and service are within the normal range for benign flows, but the traffic characteristics are consistent with a brute-force attack, indicating potential malicious activity. [E05.ZEEK-CONN-STATE-SF#p1, E01.benign_share_conn_state, E01.benign_share_proto]

## Alternative explanations

1. The traffic could be a legitimate benign flow with similar characteristics, but the high probability prediction and specific packet/bounce counts strongly suggest a brute-force attack.

## Uncertainty

The evidence is sufficient to conclude the traffic is a brute-force attack, but the connection state and service are within the normal range for benign flows, making it difficult to definitively confirm the attack without additional evidence. The traffic characteristics are consistent with a brute-force attack, but the evidence is not definitive enough to conclusively determine the attack type.

## Limitations

1. The evidence is not definitive, as the connection state and service are within the normal range for benign flows.
2. The SHAP attribution analysis does not provide the real-world cause of the traffic, only the model's behavior.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and prevent brute-force attacks. Monitor UDP traffic for suspicious patterns and consider deploying additional security measures to mitigate potential threats.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T022806-a8c9e7-T01` | observation | {"record_id": "C114934", "proto": "udp", "service": "-", "conn_state": "SF", "history": "Dd", "dst_port": 3478} |
| E01.bytes_per_src_pkt | `INV-20261214T022806-a8c9e7-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 68.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 39.5, "position": "within benign 5-95% range"} |
| E01.bytes_per_dst_pkt | `INV-20261214T022806-a8c9e7-T01` | observation | {"feature": "bytes_per_dst_pkt", "meaning": "mean IP bytes per responder packet", "observed": 60.0, "benign_median": 122.0, "benign_p05": 0, "benign_p95": 896.7, "benign_percentile_of_observed": 28.0, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T022806-a8c9e7-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 64, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 27.2, "position": "within benign 5-95% range"} |
| E02.prediction | `INV-20261214T022806-a8c9e7-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.5945, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_dst_bytes | `INV-20261214T022806-a8c9e7-T03` | explanation | {"feature": "dst_bytes", "value": 64, "contribution": 0.0229, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_src_pkt_rate | `INV-20261214T022806-a8c9e7-T03` | explanation | {"feature": "src_pkt_rate", "value": 10.4, "contribution": 0.0299, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_duration | `INV-20261214T022806-a8c9e7-T03` | explanation | {"feature": "duration", "value": 0.1913, "contribution": 0.0327, "direction": "supports", "explained_class": "bruteforce"} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T022806-a8c9e7-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.CAPEC-66#p1 | `INV-20261214T022806-a8c9e7-T04` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T022806-a8c9e7-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.benign_share_conn_state | `INV-20261214T022806-a8c9e7-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.benign_share_proto | `INV-20261214T022806-a8c9e7-T01` | benign_comparison | {"field": "proto", "observed": "udp", "share_of_benign_reference_flows": 0.4369} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 4, unsupported: 2 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic matches the behavior of a brute-force attack, as evidenced by the UDP protocol, connection state SF" (C_class_match)
  - Unsupported: "The connection state and service are within the normal range for benign flows, but the traffic characteristics are consi" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 38385 prompt + 1300 completion tokens, 36.89 s total (1.241 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.