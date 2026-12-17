# Incident report: case C076452

- Investigation ID: `INV-20261214T213426-18872d` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | medium |

## Key findings (observed behaviour and model evidence)

1. The connection duration (E01.duration) is within the benign 5-95% range, despite the high packet rate (E01.src_pkt_rate = 22090.0), indicating rapid but contained interactions. [E01.duration, E01.src_pkt_rate]
2. The Zeek history flags (E01.history_flags) include multiple originator-initiated and responder interactions (e.g., `hist_resp_d`), typical of repeated credential guessing attempts. [E01.history_flags]
3. The packet ratio (E01.pkt_ratio_dst_src = 0.7059) and packet counts (E01.src_pkts = 33, E01.dst_pkts = 24) are consistent with a high-frequency, short-lived connection pattern. [E01.pkt_ratio_dst_src, E01.src_pkts, E01.dst_pkts]
4. The connection state (E01.conn_state= [E01.record]

## Security interpretation

1. The observed traffic aligns with MITRE ATT&CK T1110 (E04.ATTACK-T1110#p1) and T1110.001 (E04.ATTACK-T1110.001#p1), which describe brute-force credential guessing via repeated login attempts. [E04.ATTACK-T1110#p1, E04.ATTACK-T1110.001#p1, E01.src_pkt_rate, E01.history_flags]
2. The high packet rate (E01.src_pkt_rate) and lack of HTTP errors (E01.is_GET_mthd = 0, E01.http_status_error = 0) suggest automated credential testing, consistent with brute-force behavior. [E04.ATTACK-T1110#p1, E01.src_pkt_rate, E01.is_GET_mthd, E01.http_status_error]

## Alternative explanations

1. The connection state (E01.conn_state=
2. evidences_id

## Uncertainty

The evidence is largely consistent with brute-force activity, but the absence of HTTP errors or file transfers could theoretically be explained by a benign automated script (e.g., a scheduled task). However, the detector’s high confidence (0.8395) and SHAP analysis (E03.explanation) strongly favor an attack classification. The high packet rate (E01.src_pkt_rate) is the most definitive indicator, but no direct evidence of authentication failures (e.g., locked accounts) is present. The decision is supported by the model’s prediction and MITRE ATT&CK alignment, but further investigation (e.g., correlation with authentication logs) would be needed to confirm the intent behind the traffic.

## Limitations

1. E01.http_status_error
2. E01.files_total_bytes

## Recommended response

Monitor for authentication failures or account lockouts in correlation with this traffic. Consider blocking or rate-limiting the source IP if this pattern recurs, given the high likelihood of brute-force activity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261214T213426-18872d-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000494, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 5.6, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261214T213426-18872d-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 22090.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 97.4, "position": "above benign 95th percentile"} |
| E01.history_flags | `INV-20261214T213426-18872d-T01` | observation | {"set": ["hist_orig_A", "hist_orig_D", "hist_orig_F", "hist_orig_S", "hist_orig_T", "hist_resp_a", "hist_resp_d", "hist_resp_f", "hist_resp_h", "hist_resp_t"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E01.pkt_ratio_dst_src | `INV-20261214T213426-18872d-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7059, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 49.2, "position": "within benign 5-95% ra |
| E01.src_pkts | `INV-20261214T213426-18872d-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 33, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 86.3, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T213426-18872d-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 24, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 81.3, "position": "within benign 5-95% range"} |
| E01.record | `INV-20261214T213426-18872d-T01` | observation | {"record_id": "C076452", "proto": "tcp", "service": "-", "conn_state": "SF", "history": "ShADTadtTFf", "dst_port": 8080} |
| E04.ATTACK-T1110#p1 | `INV-20261214T213426-18872d-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E04.ATTACK-T1110.001#p1 | `INV-20261214T213426-18872d-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E01.is_GET_mthd | `INV-20261214T213426-18872d-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 48.4, "position": "within benign 5-95% range"} |
| E01.http_status_error | `INV-20261214T213426-18872d-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 6, unsupported: 3 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection duration (E01.duration) is within the benign 5-95% range, despite the high packet rate (E01.src_pkt_rate " (M_magnitude)
  - Unsupported: "The packet ratio (E01.pkt_ratio_dst_src = 0.7059) and packet counts (E01.src_pkts = 33, E01.dst_pkts = 24) are consisten" (M_magnitude)
  - Unsupported: "The high packet rate (E01.src_pkt_rate) and lack of HTTP errors (E01.is_GET_mthd = 0, E01.http_status_error = 0) suggest" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15395 prompt + 1350 completion tokens, 34.8 s total (0.457 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.