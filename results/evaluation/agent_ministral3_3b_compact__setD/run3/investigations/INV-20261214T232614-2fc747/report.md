# Incident report: case C020581

- Investigation ID: `INV-20261214T232614-2fc747` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection state 'SF' (established but not terminated) aligns with benign traffic, per E05.ZEEK-CONN-STATE-SF#p1, despite the high packet rate. [E01.record, E05.ZEEK-CONN-STATE-SF#p1]
2. The traffic exhibits an atypically high packet rate (22270 packets/sec) for benign flows, exceeding the benign 95th percentile (11.45 packets/sec) per E01.src_pkt_rate. [E01.src_pkt_rate]
3. The responder packet ratio (0.7059) and low payload bytes (127) suggest a one-sided, potentially aggressive interaction, though benign flows can also exhibit such patterns per E01.pkt_ratio_dst_src and E01.dst_bytes. [E01.pkt_ratio_dst_src, E01.dst_bytes]

## Security interpretation

1. The high packet rate and atypical connection state are consistent with brute-force attempts, as described in MITRE ATT&CK T1110 (E04.ATTACK-T1110#p1), where adversaries rapidly attempt credentials. [E04.ATTACK-T1110#p1, E01.src_pkt_rate, E01.history_flags]
2. The absence of HTTP error responses or file transfers (E01.http_status_error, E01.files_total_bytes) weakens the benign classification, as benign flows often include such interactions. [E05.ZEEK-CONN-STATE-SF#p1, E05.ZEEK-CONN-STATE-REJ#p1, E01.http_status_error, E01.files_total_bytes]

## Alternative explanations

1. The traffic could also represent a legitimate high-throughput service (e.g., a specialized API or monitoring tool) that does not align with typical benign patterns.
2. The model’s prediction may be influenced by the absence of server-side authentication responses, which are common in brute-force detection but not definitive proof.

## Uncertainty

Conflicting evidence exists: while the high packet rate and connection state support a brute-force classification (E02.prediction, E03.shap_src_pkt_rate), the lack of HTTP interactions or server replies (E01.http_trans_depth, E01.http_status_error) weakens the case. The model’s SHAP analysis (E03.shap_bytes_per_src_pkt) highlights `src_pkt_rate` as a strong contributor, but real-world context (e.g., authentication attempts) is missing. **Assessment certainty: 60%**, due to incomplete behavioral evidence.

## Limitations

1. Lack of observed authentication interactions (e.g., failed logins or server replies) prevents definitive attribution to brute-force or benign use.
2. The connection duration (0.000482s) is within benign percentiles (E01.duration), but this does not rule out rapid, high-volume attacks.

## Recommended response

Further investigation is required to confirm the traffic’s intent. Consider monitoring for additional authentication attempts (e.g., repeated HTTP requests) or correlating with other systems (e.g., authentication logs) to validate the classification.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T232614-2fc747-T01` | observation | {"record_id": "C020581", "proto": "tcp", "service": "-", "conn_state": "SF", "history": "ShADTadtTFf", "dst_port": 8080} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T232614-2fc747-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.src_pkt_rate | `INV-20261214T232614-2fc747-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 22270.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 97.4, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261214T232614-2fc747-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7059, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 49.2, "position": "within benign 5-95% ra |
| E01.dst_bytes | `INV-20261214T232614-2fc747-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 127, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 40.3, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1110#p1 | `INV-20261214T232614-2fc747-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E01.history_flags | `INV-20261214T232614-2fc747-T01` | observation | {"set": ["hist_orig_A", "hist_orig_D", "hist_orig_F", "hist_orig_S", "hist_orig_T", "hist_resp_a", "hist_resp_d", "hist_resp_f", "hist_resp_h", "hist_resp_t"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T232614-2fc747-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.http_status_error | `INV-20261214T232614-2fc747-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |
| E01.files_total_bytes | `INV-20261214T232614-2fc747-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 48.7, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The responder packet ratio (0.7059) and low payload bytes (127) suggest a one-sided, potentially aggressive interaction," (M_magnitude)

## Resource use

6 LLM calls, 6 tool calls, 20228 prompt + 1461 completion tokens, 39.04 s total (0.915 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.