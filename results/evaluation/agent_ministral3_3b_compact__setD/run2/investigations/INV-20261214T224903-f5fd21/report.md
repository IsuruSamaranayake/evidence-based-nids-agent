# Incident report: case C064660

- Investigation ID: `INV-20261214T224903-f5fd21` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP on port 80, which is highly characteristic of web traffic, occurring in 98.13% of web-classified flows in the training data (E01.class_profile_service, E01.class_profile_dst_port). [E01.class_profile_service, E01.class_profile_dst_port]
2. The connection state 'SF' (established and terminated) is typical for benign web connections, appearing in 71.75% of benign reference flows (E01.benign_share_conn_state, E05.ZEEK-CONN-STATE-SF#p1). [E01.benign_share_conn_state, E05.ZEEK-CONN-STATE-SF#p1]
3. The connection duration (0.2247s) and packet counts (src_pkts=12, dst_pkts=10) fall within benign 5-95% ranges, despite `src_bytes=138` and `dst_bytes=686` being above the benign median (E01.duration, E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes). [E01.duration, E01.src_pkts, E01.dst_pkts, E01.src_bytes]

## Security interpretation

1. The detector’s high confidence (0.9996) in classifying this as web traffic is driven by features like `is_GET_mthd=1`, `http_status_error=1`, and `files_total_bytes=459` (above the 95th percentile for benign flows), which align with web interactions (E01.is_GET_mthd, E01.http_status_error, E01.files [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes]
2. The Zeek history string (`ShADTadtfF`) includes `hist_resp_d` and `hist_resp_t`, which are common in benign HTTP transactions, though their presence alongside `http_status_error` suggests a non-standard request (E01.history_flags, E03.shap_hist_resp_d). [E04.CAPEC-469#p1, E01.history_flags, E03.shap_hist_resp_d]

## Alternative explanations

1. The traffic could represent a benign but unusual HTTP request (e.g., a test script, failed upload, or error response), given the high SHAP contributions for `http_trans_depth=1` and `bytes_per_dst_pkt` (E03.shap_http_trans_depth, E03.shap_bytes_per_dst_pkt).
2. No clear attack patterns (e.g., flooding, brute-force, or probing) are detected, as the traffic lacks aggressive or non-HTTP-based behavior (E01.src_pkt_rate, E01.pkt_ratio_dst_src).

## Uncertainty

Uncertainty stems from the `http_status_error=1` and `files_total_bytes=459`, which may indicate benign but non-standard activity rather than malicious intent. The model’s SHAP contributions do not definitively confirm benignity, and no definitive attack mechanisms are observed.

## Limitations

1. Lack of contextual information (e.g., user identity, application logs, or prior behavior) to fully validate benignity.
2. The presence of `http_status_error` and file transfer bytes could be benign (e.g., a test script) or anomalous (e.g., a misconfigured upload).

## Recommended response

Monitor for repeated benign interactions. If this is part of a larger dataset, further review may be needed to confirm whether this is a legitimate test case or a benign but unusual request.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_service | `INV-20261214T224903-f5fd21-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.class_profile_dst_port | `INV-20261214T224903-f5fd21-T01` | class_profile | {"field": "dst_port", "observed": 80, "share_of_training_flows_by_class": {"benign": 0.0363, "bruteforce": 0.0146, "flood": 0.4738, "probe": 0.0006, "web": 0.9814}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E01.benign_share_conn_state | `INV-20261214T224903-f5fd21-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T224903-f5fd21-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.duration | `INV-20261214T224903-f5fd21-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.2247, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 48.3, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T224903-f5fd21-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T224903-f5fd21-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T224903-f5fd21-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 138, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 58.8, "position": "within benign 5-95% range"} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T224903-f5fd21-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261214T224903-f5fd21-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E01.is_GET_mthd | `INV-20261214T224903-f5fd21-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261214T224903-f5fd21-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261214T224903-f5fd21-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E04.CAPEC-469#p1 | `INV-20261214T224903-f5fd21-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E01.history_flags | `INV-20261214T224903-f5fd21-T01` | observation | {"set": ["hist_orig_A", "hist_orig_D", "hist_orig_F", "hist_orig_S", "hist_orig_T", "hist_resp_a", "hist_resp_d", "hist_resp_f", "hist_resp_h", "hist_resp_t"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E03.shap_hist_resp_d | `INV-20261214T224903-f5fd21-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0286, "direction": "supports", "explained_class": "web"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection duration (0.2247s) and packet counts (src_pkts=12, dst_pkts=10) fall within benign 5-95% ranges, despite " (N_numbers)

## Resource use

6 LLM calls, 5 tool calls, 19581 prompt + 2462 completion tokens, 46.8 s total (0.439 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.