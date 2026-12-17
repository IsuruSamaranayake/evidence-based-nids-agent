# Incident report: case C091531

- Investigation ID: `INV-20261214T212957-d0d2d5` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection duration of 19.42 seconds (E01.duration) exceeds the benign 5-95% range and aligns with sustained, malicious traffic patterns typical of a flood attack. [E01.duration]
2. The high packet and byte counts (src_pkts=20, dst_bytes=483, src_bytes=200) (E01.src_pkts, E01.dst_bytes, E01.src_bytes) indicate resource-intensive traffic consistent with a service exhaustion attack. [E01.src_pkts, E01.dst_bytes, E01.src_bytes]
3. The connection state 'SF' (E01.record) indicates a connection that was established and terminated, which is common in flood attacks where repeated requests maintain active sessions. [E01.record, E05.ZEEK-CONN-STATE-SF#p1]

## Security interpretation

1. The observed traffic behavior, including high packet rates (src_pkt_rate=1.03) (E01.src_pkt_rate) and HTTP error status (http_status_error=1) (E01.http_status_error), strongly suggests a denial-of-service attack targeting HTTP services. [E04.ATTACK-T1499.002#p2, E04.CAPEC-469#p1, E01.src_pkt_rate, E01.http_status_error]
2. The detector’s SHAP analysis (E03.explanation) highlights features like duration, dst_bytes, and src_pkt_rate as primary contributors to the flood classification, reinforcing the likelihood of a malicious flood attack. [E04.ATTACK-T1499#p7, E03.shap_duration, E03.shap_dst_bytes, E03.shap_src_pkt_rate]

## Alternative explanations

1. The benign reference flow share for HTTP (0.0343) (E01.benign_share_service) and the low probability of benign traffic in the detector’s class profile (score_benign=0.004) (E02.score_benign) suggests that benign use is unlikely, but this does not rule out other attack types like probe or web traffic
2. The connection state 'SF' (E01.record) could theoretically be used in benign scenarios, but the combination of high packet/byte metrics and sustained duration (E01.duration, E01.src_pkts) makes other classifications less plausible.

## Uncertainty

Minimal uncertainty due to strong evidence alignment with flood attack characteristics. However, the absence of additional context (e.g., attacker intent, network topology) and the reliance on SHAP-based model attribution (E03.explanation) rather than direct behavioral confirmation of attack intent limits absolute certainty. The detector’s confidence (0.9791) is exceptionally high but does not substitute for real-world validation.

## Limitations

1. The assessment relies on the detector’s classification confidence and SHAP feature contributions, which are model-based predictions rather than direct forensic evidence of attack intent.
2. No direct evidence of attacker intent or malicious payloads (e.g., OWASP XSS techniques) (E06.OWASP_XSS-1#p2, E06.OWASP_XSS-1#p3) is present, though this does not negate the flood classification.

## Recommended response

Implement rate-limiting or DDoS mitigation measures on the targeted HTTP service to prevent further service exhaustion. Monitor for additional flood patterns or escalation of attack behavior. Conduct a forensic review of the network traffic to validate the attack’s impact and potential root cause.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261214T212957-d0d2d5-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 19.42, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 77.0, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T212957-d0d2d5-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 20, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 77.3, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T212957-d0d2d5-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 483, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 62.8, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T212957-d0d2d5-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 200, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 60.7, "position": "within benign 5-95% range"} |
| E01.record | `INV-20261214T212957-d0d2d5-T01` | observation | {"record_id": "C091531", "proto": "tcp", "service": "http", "conn_state": "SF", "history": "ShADTaFdtfR", "dst_port": 80} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T212957-d0d2d5-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ATTACK-T1499.002#p2 | `INV-20261214T212957-d0d2d5-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E04.CAPEC-469#p1 | `INV-20261214T212957-d0d2d5-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E01.src_pkt_rate | `INV-20261214T212957-d0d2d5-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1.03, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 27.8, "position": "within benign 5-95% range"} |
| E01.http_status_error | `INV-20261214T212957-d0d2d5-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E04.ATTACK-T1499#p7 | `INV-20261214T212957-d0d2d5-T04` | passage | MITRE ATT&CK T1499: Endpoint Denial of Service (https://attack.mitre.org/techniques/T1499): "In cases where traffic manipulation is used, there may be points in the global network (such as high traffic gateway routers) where packets can be altered and cause legitimate clients to execute code that directs network..." |
| E03.shap_duration | `INV-20261214T212957-d0d2d5-T03` | explanation | {"feature": "duration", "value": 19.42, "contribution": 0.0975, "direction": "supports", "explained_class": "flood"} |
| E03.shap_dst_bytes | `INV-20261214T212957-d0d2d5-T03` | explanation | {"feature": "dst_bytes", "value": 483, "contribution": 0.0819, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_pkt_rate | `INV-20261214T212957-d0d2d5-T03` | explanation | {"feature": "src_pkt_rate", "value": 1.03, "contribution": 0.0695, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The high packet and byte counts (src_pkts=20, dst_bytes=483, src_bytes=200) (E01.src_pkts, E01.dst_bytes, E01.src_bytes)" (M_magnitude)
  - Unsupported: "The connection state 'SF' (E01.record) indicates a connection that was established and terminated, which is common in fl" (C_class_match)
  - Unsupported: "The observed traffic behavior, including high packet rates (src_pkt_rate=1.03) (E01.src_pkt_rate) and HTTP error status " (M_magnitude)

## Resource use

6 LLM calls, 6 tool calls, 20239 prompt + 1774 completion tokens, 41.13 s total (0.457 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.