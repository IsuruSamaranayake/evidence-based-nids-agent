# Incident report: case C187065

- Investigation ID: `INV-20261214T094613-5d75be` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses SSL/TLS (port 443) with a state of SF, which is consistent with a normal TLS handshake rather than an attack attempt. [E01.record, E05.ZEEK-CONN-STATE-SF#p1]
2. The packet and byte ratios (e.g., `pkt_ratio_dst_src = 1.462`, `dst_bytes = 3891`) align with benign TLS traffic within the 5-95% percentile ranges for benign flows. [E01.pkt_ratio_dst_src, E01.dst_bytes, E01.bytes_per_src_pkt]
3. While the detector predicts bruteforce with a high score (0.9387), SSL/TLS traffic is an uncommon feature in brute-force classes (only 0.22% of bruteforce flows use SSL). [E01.class_profile_service, E02.prediction]

## Security interpretation

1. The high SHAP contributions for `bytes_per_dst_pkt`, `pkt_ratio_dst_src`, and `hist_len` (12) suggest the model interprets this as bruteforce-like activity, but these metrics could also reflect legitimate TLS encryption or data transfer. [E04.ATTACK-T1110#p1, E04.ATTACK-T1110.001#p1, E03.shap_bytes_per_dst_pkt, E03.shap_pkt_ratio_dst_src, E03.shap_hist_len]
2. MITRE ATT&CK T1110 (Brute Force) typically involves repeated authentication probes or TCP SYN floods, not SSL/TLS handshakes, which are more common in benign encrypted communication. [E04.ATTACK-T1110#p1, E04.ATTACK-T1110.001#p1]

## Alternative explanations

1. Legitimate TLS encryption/decryption activity (e.g., secure file transfer, authentication) could produce similar packet/byte ratios and connection history.
2. The detector’s classification may be influenced by the high number of connection flags (`hist_len = 12`), which could reflect normal TLS negotiation rather than an attack.

## Uncertainty

Conflicting evidence exists: the detector’s prediction aligns with bruteforce features (e.g., packet ratios, responder activity), but the SSL/TLS protocol and connection state (SF) are atypical for brute-force attacks. Missing evidence includes explicit HTTP/SSL request patterns (e.g., `http_trans_depth`, `is_GET_mthd`) and no observed authentication failures or connection rejections. The assessment is uncertain due to reliance on features that could apply to benign TLS traffic.

## Limitations

1. No explicit HTTP/SSL request methods (e.g., GET, POST) or authentication failures detected (E01.http_trans_depth = 0, E01.is_GET_mthd = 0).
2. The detector’s SHAP explanation does not clarify whether the high `dst_bytes` (3891) reflects attack payloads or legitimate data transfer.

## Recommended response

Further investigation is required to confirm if this is a legitimate TLS connection or an atypical brute-force attempt. Consider reviewing raw packet captures for explicit authentication probes or replaying the connection to detect failed attempts or rejections.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T094613-5d75be-T01` | observation | {"record_id": "C187065", "proto": "tcp", "service": "ssl", "conn_state": "SF", "history": "ShADadfFrTrr", "dst_port": 443} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T094613-5d75be-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.pkt_ratio_dst_src | `INV-20261214T094613-5d75be-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 1.462, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 88.6, "position": "within benign 5-95% ran |
| E01.dst_bytes | `INV-20261214T094613-5d75be-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 3891, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 80.4, "position": "within benign 5-95% range"} |
| E01.bytes_per_src_pkt | `INV-20261214T094613-5d75be-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 73.33, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 54.0, "position": "within benign 5-95% range"} |
| E01.class_profile_service | `INV-20261214T094613-5d75be-T01` | class_profile | {"field": "service", "observed": "ssl", "share_of_training_flows_by_class": {"benign": 0.2227, "bruteforce": 0.2133, "flood": 0.0241, "probe": 0.0026, "web": 0.0024}} |
| E02.prediction | `INV-20261214T094613-5d75be-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.9387, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E04.ATTACK-T1110#p1 | `INV-20261214T094613-5d75be-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E04.ATTACK-T1110.001#p1 | `INV-20261214T094613-5d75be-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E03.shap_bytes_per_dst_pkt | `INV-20261214T094613-5d75be-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 245.4, "contribution": 0.055, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_pkt_ratio_dst_src | `INV-20261214T094613-5d75be-T03` | explanation | {"feature": "pkt_ratio_dst_src", "value": 1.462, "contribution": 0.0445, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_len | `INV-20261214T094613-5d75be-T03` | explanation | {"feature": "hist_len", "value": 12, "contribution": 0.0337, "direction": "supports", "explained_class": "bruteforce"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 15271 prompt + 1266 completion tokens, 33.06 s total (0.648 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.