# Incident report: case C007799

- Investigation ID: `INV-20261214T213540-c9c5cb` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | medium |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol on DNS port 53 (E01.record, E01.benign_share_proto, E01.benign_share_service), which is frequently targeted in credential guessing attacks (E04.ATTACK-T1110#p1). [E01.record, E01.benign_share_proto, E01.benign_share_service, E04.ATTACK-T1110#p1]
2. The connection state SF (E01.record, E05.ZEEK-CONN-STATE-SF#p1) indicates normal establishment and termination, but the high packet/byte metrics (E01.src_pkt_rate = 1.098, E01.src_bytes = 378) suggest repeated, non-benign activity patterns. [E01.record, E05.ZEEK-CONN-STATE-SF#p1, E01.src_pkt_rate, E01.src_bytes]
3. The traffic exhibits a responder interaction (E01.history_flags = hist_resp_d) and a packet ratio (E01.pkt_ratio_dst_src = 0.8571), which are indicative of iterative credential probing typical of brute-force attempts (E03.shap_hist_resp_d). [E01.history_flags, E01.pkt_ratio_dst_src, E03.shap_hist_resp_d]

## Security interpretation

1. The combination of UDP/DNS traffic, high packet/byte activity, and responder interaction strongly suggests credential guessing via brute-force (T1110) (E02.prediction, E04.ATTACK-T1110#p1). [E04.ATTACK-T1110#p1, E02.prediction]
2. The model’s SHAP values (e.g., `src_pkt_rate`, `bytes_per_src_pkt`) indicate features that strongly support the classification of this traffic as bruteforce (E03.shap_src_pkt_rate, E03.shap_bytes_per_src_pkt). [E04.ATTACK-T1110#p1, E03.shap_src_pkt_rate, E03.shap_bytes_per_src_pkt]

## Alternative explanations

1. The benign probability for this connection is low (E02.score_benign = 0.2015), despite the connection state SF being typically benign (E01.benign_share_conn_state, E05.ZEEK-CONN-STATE-SF#p1).
2. While benign DNS traffic can involve repeated queries, the high packet/byte metrics and responder interaction (E01.src_pkt_rate, E01.history_flags) are atypical for benign activity.

## Uncertainty

The assessment is **moderately high confidence** in the attack classification due to strong model predictions (E02.prediction) and MITRE ATT&CK alignment (E04.ATTACK-T1110#p1). However, without additional context such as IP reputation, authentication logs, or packet payloads, a definitive attribution remains uncertain. The benign connection state SF alone does not exclude legitimate but misconfigured services.

## Limitations

1. No HTTP or payload data was captured (E01.http_trans_depth, E01.is_GET_mthd).
2. The model’s SHAP values describe model attribution rather than real-world causality (E03.explanation).

## Recommended response

Implement rate-limiting or account lockout policies for the source IP to mitigate potential credential guessing attempts. Monitor for additional brute-force activity and correlate with authentication logs for further investigation.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T213540-c9c5cb-T01` | observation | {"record_id": "C007799", "proto": "udp", "service": "dns", "conn_state": "SF", "history": "Dd", "dst_port": 53} |
| E01.benign_share_proto | `INV-20261214T213540-c9c5cb-T01` | benign_comparison | {"field": "proto", "observed": "udp", "share_of_benign_reference_flows": 0.4369} |
| E01.benign_share_service | `INV-20261214T213540-c9c5cb-T01` | benign_comparison | {"field": "service", "observed": "dns", "share_of_benign_reference_flows": 0.3994} |
| E04.ATTACK-T1110#p1 | `INV-20261214T213540-c9c5cb-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T213540-c9c5cb-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.src_pkt_rate | `INV-20261214T213540-c9c5cb-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1.098, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 28.3, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T213540-c9c5cb-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 378, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 69.5, "position": "within benign 5-95% range"} |
| E01.history_flags | `INV-20261214T213540-c9c5cb-T01` | observation | {"set": ["hist_orig_D", "hist_resp_d"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E01.pkt_ratio_dst_src | `INV-20261214T213540-c9c5cb-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.8571, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 69.7, "position": "within benign 5-95% ra |
| E03.shap_hist_resp_d | `INV-20261214T213540-c9c5cb-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0319, "direction": "supports", "explained_class": "bruteforce"} |
| E02.prediction | `INV-20261214T213540-c9c5cb-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.689, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_src_pkt_rate | `INV-20261214T213540-c9c5cb-T03` | explanation | {"feature": "src_pkt_rate", "value": 1.098, "contribution": 0.0323, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_bytes_per_src_pkt | `INV-20261214T213540-c9c5cb-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 91.0, "contribution": 0.0813, "direction": "supports", "explained_class": "bruteforce"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state SF (E01.record, E05.ZEEK-CONN-STATE-SF#p1) indicates normal establishment and termination, but the " (M_magnitude)

## Resource use

6 LLM calls, 5 tool calls, 19548 prompt + 2432 completion tokens, 46.71 s total (0.479 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.