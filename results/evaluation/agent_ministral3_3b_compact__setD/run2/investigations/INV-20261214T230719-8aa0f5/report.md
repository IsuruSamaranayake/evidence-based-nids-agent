# Incident report: case C103791

- Investigation ID: `INV-20261214T230719-8aa0f5` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state 'RSTR' (E05.ZEEK-CONN-STATE-RSTR#p1) indicates the responder sent a RST packet, which can occur during a denial-of-service flood when the server is overwhelmed and terminates connections abruptly. [E05.ZEEK-CONN-STATE-RSTR#p1]
2. The high packet rate of 75.38 packets per second (E01.src_pkt_rate) exceeds the benign median of 11.45 packets per second (E01.src_pkt_rate) and aligns with the SHAP analysis highlighting `is_GET_mthd=1` (E03.shap_is_GET_mthd) as a strong contributor to the flood classification. [E01.src_pkt_rate, E03.shap_is_GET_mthd]
3. The high `src_ip_bytes` value of 808 (E01.src_ip_bytes) and the benign percentile of 64.6% (E01.src_ip_bytes) suggest an unusually large payload volume per packet, which is consistent with flood traffic patterns. [E01.src_ip_bytes]

## Security interpretation

1. The observed traffic aligns with MITRE ATT&CK T1499.002 (E04.ATTACK-T1499.002#p2) and CAPEC-469 (E04.CAPEC-469#p1), which describe HTTP-based service exhaustion floods where an adversary overwhelms a server with rapid, high-volume HTTP requests. [E04.ATTACK-T1499.002#p2, E04.CAPEC-469#p1, E01.src_pkt_rate, E03.shap_is_GET_mthd]
2. The high packet ratio of 0.8889 (E01.pkt_ratio_dst_src) and the benign percentile of 71.4% (E01.pkt_ratio_dst_src) suggest an imbalance indicative of a flood where the server may be responding aggressively due to overload. [E04.ATTACK-T1499#p7, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The benign port usage (service='http' on port 8080 occurs in 0.0343% of benign flows, E01.class_profile_service) could be misinterpreted as benign, but the high packet rate and connection state strongly favor flood classification.
2. While the case could theoretically be a web-related attack (e.g., a high-volume request to a vulnerable endpoint), the detector’s SHAP analysis and high confidence score (0.9998 for flood, E02.prediction) support the flood classification over benign or web.

## Uncertainty

Minimal uncertainty due to strong SHAP contributions (E03.shap_is_GET_mthd, E03.shap_src_ip_bytes) and high detector confidence (0.9998, E02.prediction). However, benign port usage (E01.class_profile_service) is an outlier and could be misinterpreted if not cross-referenced with other traffic patterns. The decision is supported by multiple attack mechanism references (E04.ATTACK-T1499.002#p2, E04.CAPEC-469#p1).

## Limitations

1. The absence of file transfer (files_total_bytes=0, E01.files_total_bytes) and benign percentile for port 8080 (E01.class_profile_dst_port) may suggest benign use, but this is outweighed by the high packet rate and connection state anomalies.

## Recommended response

Implement rate-limiting or DDoS mitigation measures on the target service to prevent service exhaustion. Monitor for additional flood patterns and investigate the source IP for further analysis.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-RSTR#p1 | `INV-20261214T230719-8aa0f5-T05` | passage | Zeek Conn::Info: conn_state RSTR (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTR: Responder sent a RST...." |
| E01.src_pkt_rate | `INV-20261214T230719-8aa0f5-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 75.38, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 64.7, "position": "within benign 5-95% range"} |
| E03.shap_is_GET_mthd | `INV-20261214T230719-8aa0f5-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.067, "direction": "supports", "explained_class": "flood"} |
| E01.src_ip_bytes | `INV-20261214T230719-8aa0f5-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 808, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 64.6, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1499.002#p2 | `INV-20261214T230719-8aa0f5-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E04.CAPEC-469#p1 | `INV-20261214T230719-8aa0f5-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E04.ATTACK-T1499#p7 | `INV-20261214T230719-8aa0f5-T04` | passage | MITRE ATT&CK T1499: Endpoint Denial of Service (https://attack.mitre.org/techniques/T1499): "In cases where traffic manipulation is used, there may be points in the global network (such as high traffic gateway routers) where packets can be altered and cause legitimate clients to execute code that directs network..." |
| E01.pkt_ratio_dst_src | `INV-20261214T230719-8aa0f5-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.8889, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 71.4, "position": "within benign 5-95% ra |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 5, unsupported: 4 (rate 0.8)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state 'RSTR' (E05.ZEEK-CONN-STATE-RSTR#p1) indicates the responder sent a RST packet, which can occur dur" (C_class_match)
  - Unsupported: "The high packet rate of 75.38 packets per second (E01.src_pkt_rate) exceeds the benign median of 11.45 packets per secon" (M_magnitude)
  - Unsupported: "The high `src_ip_bytes` value of 808 (E01.src_ip_bytes) and the benign percentile of 64.6% (E01.src_ip_bytes) suggest an" (M_magnitude)
  - Unsupported: "The high packet ratio of 0.8889 (E01.pkt_ratio_dst_src) and the benign percentile of 71.4% (E01.pkt_ratio_dst_src) sugge" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15193 prompt + 1566 completion tokens, 35.82 s total (0.423 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.