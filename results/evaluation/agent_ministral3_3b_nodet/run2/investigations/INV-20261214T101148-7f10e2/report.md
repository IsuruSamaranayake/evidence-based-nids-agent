# Incident report: case C032996

- Investigation ID: `INV-20261214T101148-7f10e2` (standard run, configuration `agent_ministral3_3b_nodet`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over SSL (service='ssl') with a half-open state ('SF'), which occurs in 0.2227 of benign reference flows (E01.benign_share_service, E01.class_profile_service). [E01.benign_share_service, E01.class_profile_service]
2. The packet and byte counts (src_pkts=44, dst_pkts=60, src_bytes=3020, dst_bytes=9912) are within the benign 5-95% percentile ranges (E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes). [E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes]
3. The connection duration (169.0 seconds) falls within the benign 5-95% range (0.000422–225.4 seconds) and aligns with TLS handshake behavior (E01.duration, E04.ZEEK-CONN-STATE-SF#p1). [E01.duration, E04.ZEEK-CONN-STATE-SF#p1]
4. The presence of TLS handshake flags (`hist_orig_A`, `hist_orig_D`, `hist_resp_a`, `hist_resp_d`) supports a benign HTTPS exchange rather than an attack (E01.history_flags). [E01.history_flags]

## Security interpretation

1. The observed TLS handshake behavior (half-open state 'SF', full packet exchange) is consistent with a legitimate client-server interaction, not an attack mechanism like port scanning (CAPEC-300#p1, CAPEC-308#p2) or probe activity (ATTACK-T1046#p1). [E04.ZEEK-CONN-STATE-SF#p1, E03.CAPEC-300#p1, E01.src_pkt_rate, E01.duration]
2. The absence of HTTP methods, status codes, or file transfers (E01.http_trans_depth, E01.files_total_bytes) rules out web-based attacks (e.g., XSS, SQLi) and supports benign classification. [E02.OWASP_XSS-1#p2, E02.OWASP_XSS-1#p3, E01.http_trans_depth, E01.files_total_bytes]

## Alternative explanations

1. A probe or port scan could theoretically use SSL/TLS (E01.class_profile_dst_port), but the flow’s duration and packet volume exceed typical probe characteristics (E01.src_pkt_rate, E01.duration).

## Uncertainty

No conflicting evidence exists, but the absence of HTTP-specific features (e.g., `http_status_error`) and the benign percentile for `src_pkt_rate` (14.7%) suggests this is a TLS handshake rather than a probe or attack. However, if the flow were part of a larger attack campaign, additional context (e.g., lateral movement or data exfiltration) would be required to confirm benign intent.

## Limitations

1. No prior attack context or related flows were analyzed beyond this single connection.

## Recommended response

Monitor for follow-up activity (e.g., repeated connections, data exfiltration) or escalate if suspicious patterns emerge in related flows.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_service | `INV-20261214T101148-7f10e2-T01` | benign_comparison | {"field": "service", "observed": "ssl", "share_of_benign_reference_flows": 0.2227} |
| E01.class_profile_service | `INV-20261214T101148-7f10e2-T01` | class_profile | {"field": "service", "observed": "ssl", "share_of_training_flows_by_class": {"benign": 0.2227, "bruteforce": 0.2133, "flood": 0.0241, "probe": 0.0026, "web": 0.0024}} |
| E01.src_pkts | `INV-20261214T101148-7f10e2-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 44, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 90.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T101148-7f10e2-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 60, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 91.5, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T101148-7f10e2-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 3020, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 84.7, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T101148-7f10e2-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 9912, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 91.5, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261214T101148-7f10e2-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 169.0, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 93.9, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T101148-7f10e2-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.history_flags | `INV-20261214T101148-7f10e2-T01` | observation | {"set": ["hist_orig_A", "hist_orig_D", "hist_orig_F", "hist_orig_S", "hist_orig_T", "hist_resp_a", "hist_resp_d", "hist_resp_f", "hist_resp_h", "hist_resp_t"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E03.CAPEC-300#p1 | `INV-20261214T101148-7f10e2-T03` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E01.src_pkt_rate | `INV-20261214T101148-7f10e2-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 0.2603, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 14.7, "position": "within benign 5-95% range"} |
| E02.OWASP_XSS-1#p2 | `INV-20261214T101148-7f10e2-T02` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E02.OWASP_XSS-1#p3 | `INV-20261214T101148-7f10e2-T02` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E01.http_trans_depth | `INV-20261214T101148-7f10e2-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 46.8, "position": "within benign 5-95% range"} |
| E01.files_total_bytes | `INV-20261214T101148-7f10e2-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 48.7, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed TLS handshake behavior (half-open state 'SF', full packet exchange) is consistent with a legitimate client-" (K_knowledge)

## Resource use

5 LLM calls, 4 tool calls, 14161 prompt + 1723 completion tokens, 36.55 s total (0.007 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.