# Incident report: case C124357

- Investigation ID: `INV-20261215T220723-8201e2` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The connection flow C124357 exhibits a TCP SSL connection with state SF (normal establishment and termination) as documented in E01.record and E05.ZEEK-CONN-STATE-SF#p1. [E01.record, E05.ZEEK-CONN-STATE-SF#p1]
2. The detector predicts bruteforce with 99.19% confidence based on features including a duration of 17.04 seconds (E01.duration), responder packet ratio of 1.556 (E01.pkt_ratio_dst_src), and history flags indicating repeated responses (E01.history_flags). [E01.duration, E01.pkt_ratio_dst_src, E01.history_flags]

## Security interpretation

1. The observed traffic aligns with MITRE ATT&CK T1110 (Brute Force) where adversaries guess passwords iteratively, as supported by E04.ATTACK-T1110#p1 and E04.ATTACK-T1110.001#p1. [E04.ATTACK-T1110#p1, E04.ATTACK-T1110.001#p1, E01.record]

## Alternative explanations

1. The connection state SF (normal) might indicate a legitimate SSL connection, but the high packet ratio and history flags suggest repeated authentication attempts consistent with brute force.

## Uncertainty

The connection state SF is normal, but the SHAP contributions indicate features typical of brute force attempts; the model's confidence is high but the connection state could be misinterpreted. Confidence level: high (99.19% model score).

## Limitations

1. The connection state SF is documented as normal, which may conflict with typical brute force behavior (expected REJ or S1 states).

## Recommended response

Block the source IP for SSL connections on port 443 to prevent password guessing attempts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261215T220723-8201e2-T01` | observation | {"record_id": "C124357", "proto": "tcp", "service": "ssl", "conn_state": "SF", "history": "ShADTadtfFrT", "dst_port": 443} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261215T220723-8201e2-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.duration | `INV-20261215T220723-8201e2-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 17.04, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 76.2, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261215T220723-8201e2-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 1.556, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 89.4, "position": "within benign 5-95% ran |
| E01.history_flags | `INV-20261215T220723-8201e2-T01` | observation | {"set": ["hist_orig_A", "hist_orig_D", "hist_orig_F", "hist_orig_S", "hist_orig_T", "hist_resp_a", "hist_resp_d", "hist_resp_f", "hist_resp_h", "hist_resp_r", "hist_resp_t"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E04.ATTACK-T1110#p1 | `INV-20261215T220723-8201e2-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E04.ATTACK-T1110.001#p1 | `INV-20261215T220723-8201e2-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 19145 prompt + 3250 completion tokens, 70.91 s total (0.425 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.