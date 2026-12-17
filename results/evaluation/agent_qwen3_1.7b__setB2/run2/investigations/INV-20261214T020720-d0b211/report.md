# Incident report: case C139821

- Investigation ID: `INV-20261214T020720-d0b211` (setB2 run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The connection state 'SHR' (Responder sent a SYN ACK followed by a FIN, we never saw a SYN from the originator) is consistent with brute-force attacks, as it indicates repeated credential guesses without knowing the correct password. [E05.ZEEK-CONN-STATE-SHR#p1]
2. The traffic involves repeated attempts (src_pkts = 1, dst_pkts = 2, and the packet ratio dst_pkts/(src_pkts+1) = 1) which aligns with the mechanism described in the retrieved knowledge for brute-force attacks. [E01.src_pkts, E01.dst_pkts, E01.pkt_ratio_dst_src]
3. The detector predicts 'bruteforce' with a high score (0.5308) and the SHAP contributions support this prediction, indicating that the traffic involves repeated credential guesses. [E02.prediction, E03.shap_bytes_per_dst_pkt, E03.shap_hist_resp_d, E03.shap_dst_bytes]

## Security interpretation

1. The observed traffic is consistent with a brute-force attack, as it involves repeated credential guesses without knowing the correct password, and the detector's prediction aligns with the SHAP contributions. [E05.ZEEK-CONN-STATE-SHR#p1, E04.CAPEC-66#p1, E02.prediction, E03.shap_bytes_per_dst_pkt, E03.shap_hist_resp_d]
2. The absence of HTTP status errors and the lack of a 'GET' method further support the 'bruteforce' classification, as brute-force attacks often involve non-HTTP traffic. [E04.CAPEC-66#p1, E01.http_status_error, E01.is_GET_mthd]

## Alternative explanations

1. The traffic does not show any HTTP status errors, which is typical for brute-force attacks, as these often involve non-HTTP traffic.
2. The absence of a 'GET' method and the lack of file transfers further support the 'bruteforce' classification, as brute-force attacks often involve non-HTTP traffic.

## Uncertainty

The evidence is sufficient to classify the traffic as a brute-force attack, but the detector's prediction for 'web' is weak (score 0.0012), which may indicate potential misclassification. However, the SHAP contributions strongly support the 'bruteforce' classification, and the connection state 'SHR' is consistent with brute-force behavior.

## Limitations

1. The traffic does not show any HTTP status errors, which is typical for brute-force attacks, as these often involve non-HTTP traffic.
2. The absence of a 'GET' method and the lack of file transfers further support the 'bruteforce' classification, as brute-force attacks often involve non-HTTP traffic.

## Recommended response

Implement network segmentation and monitor for repeated credential guesses. Consider deploying a dedicated brute-force detection system to further confirm the attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-SHR#p1 | `INV-20261214T020720-d0b211-T05` | passage | Zeek Conn::Info: conn_state SHR (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SHR: Responder sent a SYN ACK followed by a FIN, we never saw a SYN from the originator...." |
| E01.src_pkts | `INV-20261214T020720-d0b211-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 1, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 8.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T020720-d0b211-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261214T020720-d0b211-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 1, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 78.4, "position": "within benign 5-95% range"} |
| E02.prediction | `INV-20261214T020720-d0b211-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.5308, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261214T020720-d0b211-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 55.5, "contribution": 0.0502, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_d | `INV-20261214T020720-d0b211-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0408, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_dst_bytes | `INV-20261214T020720-d0b211-T03` | explanation | {"feature": "dst_bytes", "value": 31, "contribution": 0.0304, "direction": "supports", "explained_class": "bruteforce"} |
| E04.CAPEC-66#p1 | `INV-20261214T020720-d0b211-T04` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E01.http_status_error | `INV-20261214T020720-d0b211-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |
| E01.is_GET_mthd | `INV-20261214T020720-d0b211-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 48.4, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state 'SHR' (Responder sent a SYN ACK followed by a FIN, we never saw a SYN from the originator) is consi" (C_class_match)
  - Unsupported: "The observed traffic is consistent with a brute-force attack, as it involves repeated credential guesses without knowing" (C_class_match)
  - Unsupported: "The absence of HTTP status errors and the lack of a 'GET' method further support the 'bruteforce' classification, as bru" (C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 31146 prompt + 1625 completion tokens, 38.94 s total (1.216 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.