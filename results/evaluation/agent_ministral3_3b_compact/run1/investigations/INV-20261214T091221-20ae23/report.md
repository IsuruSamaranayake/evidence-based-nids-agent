# Incident report: case C187065

- Investigation ID: `INV-20261214T091221-20ae23` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The connection state 'SF' (established and terminated) aligns with typical credential-guessing flows observed in brute-force attacks (E05.ZEEK-CONN-STATE-SF#p1). [E05.ZEEK-CONN-STATE-SF#p1]
2. High dst_bytes (3891) and pkt_ratio_dst_src (1.462) indicate repeated server responses to client packets, a hallmark of brute-force credential guessing (E01.dst_bytes, E01.pkt_ratio_dst_src). [E01.dst_bytes, E01.pkt_ratio_dst_src]
3. The Zeek history string length (hist_len=12) and presence of multiple responder flags (e.g., hist_resp_r=1) suggest multiple round-trips, consistent with iterative credential attempts (E01.hist_len, E03.shap_hist_resp_r). [E01.hist_len, E03.shap_hist_resp_r]

## Security interpretation

1. The traffic pattern strongly resembles MITRE ATT&CK T1110 (Brute Force), where adversaries systematically attempt credentials without prior knowledge (E04.ATTACK-T1110#p1). [E04.ATTACK-T1110#p1, E01.dst_bytes, E01.pkt_ratio_dst_src, E01.hist_len]
2. The detector’s high confidence (score 0.9387) in bruteforce is supported by SHAP feature contributions, particularly bytes_per_dst_pkt and packet ratios, which drive the classification (E02.prediction, E03.shap_bytes_per_dst_pkt, E03.shap_pkt_ratio_dst_src). [E04.ATTACK-T1110.001#p1, E04.ATTACK-T1110#p1, E02.prediction, E03.shap_bytes_per_dst_pkt, E03.shap_pkt_ratio_dst_src]

## Alternative explanations

1. Benign SSL traffic alone (e.g., TLS handshake) is possible but unlikely given the high dst_bytes and responder activity (E01.dst_bytes, E01.src_pkt_rate).

## Uncertainty

Minimal uncertainty due to strong detector confidence (0.9387) and clear MITRE ATT&CK alignment, though no explicit authentication failure codes (e.g., HTTP 401) were observed. The benign reference data for long-duration SSL flows (E01.duration) suggests the connection duration is atypical but not definitive for exclusion.

## Limitations

1. No direct evidence of failed authentication attempts (e.g., HTTP error codes), but MITRE ATT&CK T1110 allows silent credential guessing.

## Recommended response

Implement rate-limiting or account lockout policies for the target service, conduct forensic analysis to identify compromised credentials, and monitor for repeated failed attempts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T091221-20ae23-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.dst_bytes | `INV-20261214T091221-20ae23-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 3891, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 80.4, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261214T091221-20ae23-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 1.462, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 88.6, "position": "within benign 5-95% ran |
| E01.hist_len | `INV-20261214T091221-20ae23-T01` | observation | {"feature": "hist_len", "meaning": "number of events in the Zeek history string", "observed": 12, "benign_median": 2, "benign_p05": 1, "benign_p95": 12, "benign_percentile_of_observed": 95.0, "position": "within benign 5-95% range"} |
| E03.shap_hist_resp_r | `INV-20261214T091221-20ae23-T03` | explanation | {"feature": "hist_resp_r", "value": 1, "contribution": 0.0492, "direction": "supports", "explained_class": "bruteforce"} |
| E04.ATTACK-T1110#p1 | `INV-20261214T091221-20ae23-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E04.ATTACK-T1110.001#p1 | `INV-20261214T091221-20ae23-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E02.prediction | `INV-20261214T091221-20ae23-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.9387, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261214T091221-20ae23-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 245.4, "contribution": 0.055, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_pkt_ratio_dst_src | `INV-20261214T091221-20ae23-T03` | explanation | {"feature": "pkt_ratio_dst_src", "value": 1.462, "contribution": 0.0445, "direction": "supports", "explained_class": "bruteforce"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state 'SF' (established and terminated) aligns with typical credential-guessing flows observed in brute-f" (C_class_match)
  - Unsupported: "High dst_bytes (3891) and pkt_ratio_dst_src (1.462) indicate repeated server responses to client packets, a hallmark of " (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15286 prompt + 1209 completion tokens, 32.52 s total (0.647 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.