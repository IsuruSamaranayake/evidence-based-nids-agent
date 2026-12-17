# Incident report: case C156739

- Investigation ID: `INV-20261214T233427-35a17a` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP (E01.record, E01.benign_share_proto) and exhibits a connection state of SF (E01.record, E05.ZEEK-CONN-STATE-SF#p1), which is common in both benign and brute-force traffic. [E01.record, E01.benign_share_proto, E05.ZEEK-CONN-STATE-SF#p1]
2. The packet rate (src_pkt_rate = 25540 pps, E01.src_pkt_rate) exceeds the benign 95th percentile (E01.src_pkt_rate), suggesting rapid, repetitive activity. [E01.src_pkt_rate]
3. The connection duration (0.000292 s, E01.duration) is below the benign 5th percentile, indicating a very short-lived interaction. [E01.duration]
4. The absence of file transfers (files_total_bytes = 0, E01.files_total_bytes) and HTTP errors (http_status_error = 0, E01.http_status_error) aligns with lightweight, possibly credential-guessing behavior. [E01.files_total_bytes, E01.http_status_error]

## Security interpretation

1. The high packet rate and short-lived interactions are consistent with brute-force attempts (T1110, E04.ATTACK-T1110#p1), where attackers repeatedly initiate connections to guess credentials. [E04.ATTACK-T1110#p1, E01.src_pkt_rate, E01.duration]
2. The lack of server-side response flags (e.g., `hist_resp_d` = 1, E01.history_flags) and benign-like byte counts (src_bytes = 290, dst_bytes = 127, E01.src_bytes, E01.dst_bytes) suggest the traffic may be benign or incomplete. [E04.ATTACK-T1110.001#p2, E01.src_bytes, E01.dst_bytes, E01.history_flags]

## Alternative explanations

1. The connection could represent a benign, high-frequency request (e.g., a single HTTP request with rapid retries for caching or load balancing).
2. The traffic may be part of a legitimate but unusual service interaction (e.g., a lightweight API polling mechanism).

## Uncertainty

The assessment is uncertain due to conflicting evidence: while the high packet rate and short duration strongly suggest brute-force behavior, the absence of server-side authentication failures and benign-like payload sizes create ambiguity. Additional server logs or deeper inspection of the destination service would be required to confirm or refute this as an attack.

## Limitations

1. No server-side response data (e.g., connection rejections, rate-limiting) is available to validate repeated connection attempts.
2. The detector’s prediction relies on machine learning attribution (SHAP values, E03.explanation), which does not confirm real-world causality.

## Recommended response

Conduct further investigation by checking server-side logs for authentication failures, rate-limiting, or connection rejections. If no evidence of repeated failed attempts is found, the traffic may be benign. If server logs confirm repeated connection attempts, correlate with other indicators (e.g., unusual ports, payload patterns) to confirm or rule out brute-force activity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T233427-35a17a-T01` | observation | {"record_id": "C156739", "proto": "tcp", "service": "-", "conn_state": "SF", "history": "ShADTaTdtFf", "dst_port": 8080} |
| E01.benign_share_proto | `INV-20261214T233427-35a17a-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T233427-35a17a-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.src_pkt_rate | `INV-20261214T233427-35a17a-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 25540.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 99.6, "position": "above benign 95th percentile"} |
| E01.duration | `INV-20261214T233427-35a17a-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000292, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 2.6, "position": "below benign 5th percentile"} |
| E01.files_total_bytes | `INV-20261214T233427-35a17a-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 48.7, "position": "within benign 5-95% range"} |
| E01.http_status_error | `INV-20261214T233427-35a17a-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1110#p1 | `INV-20261214T233427-35a17a-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E04.ATTACK-T1110.001#p2 | `INV-20261214T233427-35a17a-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Guessing passwords can be a risky option because it could cause numerous authentication failures and account lockouts, depending on the organization's login failure policies...." |
| E01.src_bytes | `INV-20261214T233427-35a17a-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 290, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 65.3, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T233427-35a17a-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 127, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 40.3, "position": "within benign 5-95% range"} |
| E01.history_flags | `INV-20261214T233427-35a17a-T01` | observation | {"set": ["hist_orig_A", "hist_orig_D", "hist_orig_F", "hist_orig_S", "hist_orig_T", "hist_resp_a", "hist_resp_d", "hist_resp_f", "hist_resp_h", "hist_resp_t"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection uses TCP (E01.record, E01.benign_share_proto) and exhibits a connection state of SF (E01.record, E05.ZEEK" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 15497 prompt + 1515 completion tokens, 35.6 s total (0.46 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.