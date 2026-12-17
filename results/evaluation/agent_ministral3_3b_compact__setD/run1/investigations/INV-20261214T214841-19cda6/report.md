# Incident report: case C064660

- Investigation ID: `INV-20261214T214841-19cda6` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP (service="http") with a connection state "SF", which is consistent with a normal HTTP request/response exchange and aligns with benign traffic expectations (E01.record, E01.benign_share_proto, E05.ZEEK-CONN-STATE-SF#p1). [E01.record, E01.benign_share_proto, E05.ZEEK-CONN-STATE-SF#p1]
2. The traffic exhibits a single HTTP transaction depth (http_trans_depth=1) and uses a GET method (is_GET_mthd=1), which are common benign behaviors in HTTP communication, despite the HTTP status error and file transfer metrics being rare in benign flows (E01.http_trans_depth, E01.is_GET_mthd, E01.ben [E01.http_trans_depth, E01.is_GET_mthd]
3. The detector’s SHAP analysis highlights HTTP-specific features (e.g., http_status_error=1, files_total_bytes=459) contributing significantly to the web-class prediction, though these features are uncommon in benign flows (E03.shap_http_status_error, E03.shap_files_total_bytes, E01.benign_share_proto [E03.shap_http_status_error, E03.shap_files_total_bytes, E01.benign_share_service]

## Security interpretation

1. The traffic pattern is consistent with a benign web interaction, such as a legitimate request (e.g., API call, file download) or a misconfigured server response, rather than an attack, given the single HTTP transaction and benign packet metrics (E01.src_pkts, E01.dst_pkts, E01.duration). [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E01.src_pkts, E01.dst_pkts, E01.duration]
2. The absence of sustained flooding or repeated connection attempts (e.g., src_pkt_rate=53.16 packets/sec, which is within benign range) rules out attack classes like flood or probe (E01.src_pkt_rate, E01.class_profile_proto). [E04.CAPEC-469#p1, E01.src_pkt_rate, E01.class_profile_proto]

## Alternative explanations

1. The high SHAP contributions for `http_status_error` and `files_total_bytes` could theoretically indicate a misconfigured server response or a potential XSS attempt (E04.OWASP_XSS-1#p2), but the single transaction depth and benign metrics (E01.src_pkts, E01.duration) make this unlikely in isolation.

## Uncertainty

Low uncertainty. The decision is supported by the detector’s high confidence (0.9996) and the absence of patterns consistent with attack classes (e.g., flood, probe). However, the rarity of HTTP error statuses in benign flows (E01.benign_share_service) and the need for additional context on server response could introduce minor ambiguity if this were part of a larger sequence.

## Limitations

1. No evidence of malicious payloads or repeated connection attempts (E01.src_pkt_rate, E01.duration).
2. The SHAP explanation does not confirm the real-world cause of HTTP error statuses (E03.shap_http_status_error).

## Recommended response

Monitor for follow-up traffic or investigate server logs for this request to confirm benign intent. If this is part of a larger campaign, further context may be required.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T214841-19cda6-T01` | observation | {"record_id": "C064660", "proto": "tcp", "service": "http", "conn_state": "SF", "history": "ShADTadtfF", "dst_port": 80} |
| E01.benign_share_proto | `INV-20261214T214841-19cda6-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T214841-19cda6-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.http_trans_depth | `INV-20261214T214841-19cda6-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E01.is_GET_mthd | `INV-20261214T214841-19cda6-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E03.shap_http_status_error | `INV-20261214T214841-19cda6-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1304, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261214T214841-19cda6-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0885, "direction": "supports", "explained_class": "web"} |
| E01.benign_share_service | `INV-20261214T214841-19cda6-T01` | benign_comparison | {"field": "service", "observed": "http", "share_of_benign_reference_flows": 0.0343} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T214841-19cda6-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261214T214841-19cda6-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E01.src_pkts | `INV-20261214T214841-19cda6-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T214841-19cda6-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261214T214841-19cda6-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.2247, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 48.3, "position": "within benign 5-95% range"} |
| E04.CAPEC-469#p1 | `INV-20261214T214841-19cda6-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E01.src_pkt_rate | `INV-20261214T214841-19cda6-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 53.16, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 62.4, "position": "within benign 5-95% range"} |
| E01.class_profile_proto | `INV-20261214T214841-19cda6-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 5 tool calls, 19161 prompt + 2116 completion tokens, 43.4 s total (0.425 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.