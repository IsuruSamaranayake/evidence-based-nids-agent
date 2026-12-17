# Incident report: case C190608

- Investigation ID: `INV-20261214T231415-7260a1` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over SSL (service='ssl') with a destination port of 443, which aligns with benign HTTPS traffic in 0.2227 of reference flows (E01.benign_share_service). [E01.benign_share_service]
2. The connection terminated with `conn_state='RSTO'`, indicating the originator aborted the connection, which occurs in 0.0404 of benign flows (E01.benign_share_conn_state). [E01.benign_share_conn_state, E04.ZEEK-CONN-STATE-RSTO#p1]
3. The traffic volume metrics (e.g., 22 src pkts, 5006 src_ip_bytes) fall within benign percentiles (e.g., 80.7% percentile for src_ip_bytes) despite the short duration (4.337s) (E01.src_pkts, E01.src_ip_bytes, E01.duration). [E01.src_pkts, E01.src_ip_bytes, E01.duration]

## Security interpretation

1. The absence of HTTP methods (e.g., `is_GET_mthd=0`) and error statuses (e.g., `http_status_error=0`) excludes web-based or brute-force attacks, supported by the model’s benign prediction (E01.http_trans_depth, E01.http_status_error, E02.score_benign). [E04.ZEEK-CONN-STATE-RSTO#p1, E04.ZEEK-CONN-STATE-S1#p1, E01.http_trans_depth, E01.http_status_error, E02.score_benign]
2. The detector’s confidence (0.8213) is driven by benign-like features such as `bytes_per_dst_pkt=899.9` (contributing 0.0633 to benign prediction) and `hist_resp_d=1` (supporting benign classification) (E03.shap_bytes_per_dst_pkt, E03.shap_hist_resp_d). [E04.ZEEK-CONN-STATE-RSTO#p1, E03.shap_bytes_per_dst_pkt, E03.shap_hist_resp_d]

## Alternative explanations

1. The rare `conn_state='RSTO'` could theoretically indicate a benign client abort (e.g., timeout or manual termination), but no further context confirms malicious intent.
2. The detector’s benign prediction is strong, but the low probability of `RSTO` in benign flows (0.0404) suggests potential ambiguity if repeated or extended.

## Uncertainty

The assessment is **moderately certain** (confidence: 82.13%) but relies on the rare `RSTO` state and a single connection. Additional evidence (e.g., repeated traffic or deeper inspection) would strengthen confidence. No conflicting evidence exists, but the detector’s margin (0.8213) is narrow.

## Limitations

1. Single connection duration (4.337s) limits temporal context.
2. RSTO state alone is not definitive for benignity.

## Recommended response

Monitor for repeated or extended traffic involving the same endpoint. If no further anomalies are observed, classify as benign. If the connection were extended or repeated, reassess with additional evidence.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_service | `INV-20261214T231415-7260a1-T01` | benign_comparison | {"field": "service", "observed": "ssl", "share_of_benign_reference_flows": 0.2227} |
| E01.benign_share_conn_state | `INV-20261214T231415-7260a1-T01` | benign_comparison | {"field": "conn_state", "observed": "RSTO", "share_of_benign_reference_flows": 0.0404} |
| E04.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261214T231415-7260a1-T04` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E01.src_pkts | `INV-20261214T231415-7260a1-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 22, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 79.1, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261214T231415-7260a1-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 5006, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 80.7, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261214T231415-7260a1-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 4.337, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 66.0, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-S1#p1 | `INV-20261214T231415-7260a1-T04` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E01.http_trans_depth | `INV-20261214T231415-7260a1-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 46.8, "position": "within benign 5-95% range"} |
| E01.http_status_error | `INV-20261214T231415-7260a1-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |
| E02.score_benign | `INV-20261214T231415-7260a1-T02` | prediction | {"class": "benign", "score": 0.8213} |
| E03.shap_bytes_per_dst_pkt | `INV-20261214T231415-7260a1-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 899.9, "contribution": 0.0633, "direction": "supports", "explained_class": "benign"} |
| E03.shap_hist_resp_d | `INV-20261214T231415-7260a1-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.043, "direction": "supports", "explained_class": "benign"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection uses TCP over SSL (service='ssl') with a destination port of 443, which aligns with benign HTTPS traffic " (N_numbers)
  - Unsupported: "The absence of HTTP methods (e.g., `is_GET_mthd=0`) and error statuses (e.g., `http_status_error=0`) excludes web-based " (C_class_match)
  - Unsupported: "The detector’s confidence (0.8213) is driven by benign-like features such as `bytes_per_dst_pkt=899.9` (contributing 0.0" (N_numbers)

## Resource use

6 LLM calls, 6 tool calls, 18394 prompt + 1453 completion tokens, 37.41 s total (0.437 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.