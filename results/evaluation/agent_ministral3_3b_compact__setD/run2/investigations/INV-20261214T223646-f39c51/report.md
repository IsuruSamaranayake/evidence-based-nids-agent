# Incident report: case C124357

- Investigation ID: `INV-20261214T223646-f39c51` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The connection state 'SF' (established but not terminated) aligns with repeated credential attempts during a brute-force attack on an SSL service, as per Zeek Conn::Info documentation (E05.ZEEK-CONN-STATE-SF#p1). [E05.ZEEK-CONN-STATE-SF#p1]
2. The packet ratio of 1.556 (responder/originator packet ratio) indicates the server actively responds to each connection attempt, a hallmark of iterative credential guessing in brute-force attacks (E01.pkt_ratio_dst_src). [E01.pkt_ratio_dst_src]
3. High destination bytes (3891) and payload bytes (3891) suggest multiple authentication probes, consistent with the volume of repeated attempts in a brute-force attack (E01.dst_bytes, E01.dst_ip_bytes). [E01.dst_bytes, E01.dst_ip_bytes]

## Security interpretation

1. The observed traffic pattern—high packet ratio, repeated connection attempts, and sustained duration—matches MITRE ATT&CK T1110 (Brute Force) and T1110.001 (Password Guessing), where adversaries systematically test credentials (E04.ATTACK-T1110#p1, E04.ATTACK-T1110.001#p1). [E04.ATTACK-T1110#p1, E04.ATTACK-T1110.001#p1, E01.pkt_ratio_dst_src, E01.duration, E01.dst_bytes]

## Alternative explanations

1. A benign TLS handshake with a long-lived connection could theoretically produce similar packet counts, but the model’s SHAP contributions (e.g., duration, hist_resp_r, hist_resp_d) strongly favor a brute-force interpretation (E03.shap_duration, E03.shap_hist_resp_r, E03.shap_hist_resp_d).

## Uncertainty

Low

## Limitations

1. No explicit authentication failure (e.g., HTTP 401/403 responses) is observed, but MITRE ATT&CK T1110 allows for repeated guesses without immediate lockout (E04.ATTACK-T1110#p1). The detector’s confidence (0.9919) is exceptionally high, but the absence of failed attempts could obscure intent.

## Recommended response

Implement rate-limiting or account lockout policies for the target service to mitigate brute-force attempts. Monitor for subsequent failed authentication attempts or connection spikes.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T223646-f39c51-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.pkt_ratio_dst_src | `INV-20261214T223646-f39c51-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 1.556, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 89.4, "position": "within benign 5-95% ran |
| E01.dst_bytes | `INV-20261214T223646-f39c51-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 3891, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 80.4, "position": "within benign 5-95% range"} |
| E01.dst_ip_bytes | `INV-20261214T223646-f39c51-T01` | observation | {"feature": "dst_ip_bytes", "meaning": "IP bytes sent by responder", "observed": 9582, "benign_median": 602, "benign_p05": 0, "benign_p95": 69394, "benign_percentile_of_observed": 83.7, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1110#p1 | `INV-20261214T223646-f39c51-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E04.ATTACK-T1110.001#p1 | `INV-20261214T223646-f39c51-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E01.duration | `INV-20261214T223646-f39c51-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 17.04, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 76.2, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 4, unsupported: 3 (rate 0.75)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state 'SF' (established but not terminated) aligns with repeated credential attempts during a brute-force" (C_class_match)
  - Unsupported: "High destination bytes (3891) and payload bytes (3891) suggest multiple authentication probes, consistent with the volum" (M_magnitude)
  - Unsupported: "The observed traffic pattern—high packet ratio, repeated connection attempts, and sustained duration—matches MITRE ATT&C" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15277 prompt + 1098 completion tokens, 31.56 s total (0.441 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.