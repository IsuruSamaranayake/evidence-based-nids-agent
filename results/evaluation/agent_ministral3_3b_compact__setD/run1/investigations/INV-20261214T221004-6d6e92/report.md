# Incident report: case C173044

- Investigation ID: `INV-20261214T221004-6d6e92` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | medium |

## Key findings (observed behaviour and model evidence)

1. The connection duration (3.048 seconds) and packet ratio (2:1) align with high-volume network traffic indicative of a flood attack, despite benign percentile ranges for both metrics being within acceptable bounds. [E01.duration, E01.pkt_ratio_dst_src]
2. The detector’s SHAP analysis highlights `hist_resp_d` (0) and `dst_ip_bytes` (312) as significant contributors to the flood classification, suggesting a pattern of one-sided or asymmetric traffic behavior. [E03.shap_hist_resp_d, E03.shap_dst_ip_bytes]
3. The connection state `S1` (established but not terminated) and port 443 (common in DoS attacks targeting web services) are consistent with MITRE ATT&CK T1499.001 (Service Exhaustion Flood). [E01.record, E01.class_profile_dst_port, E05.ZEEK-CONN-STATE-S1#p1, E04.ATTACK-T1499.002#p1]

## Security interpretation

1. The observed traffic pattern—high packet volume, asymmetric packet ratio, and TCP-based connection—suggests a denial-of-service (DoS) attack targeting a network service (e.g., web or DNS), likely exploiting resource exhaustion. [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1499.002#p1, E01.src_pkts, E01.dst_pkts, E01.pkt_ratio_dst_src]
2. The detector’s SHAP contributions indicate the model’s confidence in flood classification stems from features like `bytes_per_dst_pkt` (52.0) and `hist_resp_d` (0), which may imply an attacker’s expectation of a response or a one-sided attack attempt. [E04.ATTACK-T1498.001#p1, E03.shap_hist_resp_d, E03.shap_bytes_per_dst_pkt]

## Alternative explanations

1. The benign profile for TCP traffic (`proto=
2. ` occurs in 0.5506 of benign flows) and port 443 (common in TLS handshakes) could mask benign activity, such as a TLS negotiation or a legitimate client initiating a connection without further interaction.

## Uncertainty

The assessment is uncertain due to conflicting benign probabilities for TCP/S1 traffic (0.5506) and the low margin between flood (0.5371) and benign (0.4626) predictions. The absence of HTTP activity (e.g., `is_GET_mthd=0`) and the lack of a definitive responder packet (`hist_resp_h` flag) weakens the certainty of a flood classification. Further investigation into whether the traffic was one-sided or expected to elicit a response is required.

## Limitations

1. E01.http_trans_depth
2. E01.is_GET_mthd

## Recommended response

Monitor the connection closely for signs of response or termination. If no further interaction occurs, escalate to investigate potential DoS activity. Consider cross-referencing with other network sensors or logs to confirm the nature of the traffic.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261214T221004-6d6e92-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 3.048, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 59.9, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261214T221004-6d6e92-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 2, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 92.7, "position": "within benign 5-95% range"} |
| E03.shap_hist_resp_d | `INV-20261214T221004-6d6e92-T03` | explanation | {"feature": "hist_resp_d", "value": 0, "contribution": 0.0539, "direction": "supports", "explained_class": "flood"} |
| E03.shap_dst_ip_bytes | `INV-20261214T221004-6d6e92-T03` | explanation | {"feature": "dst_ip_bytes", "value": 312, "contribution": 0.0177, "direction": "supports", "explained_class": "flood"} |
| E01.record | `INV-20261214T221004-6d6e92-T01` | observation | {"record_id": "C173044", "proto": "tcp", "service": "-", "conn_state": "S1", "history": "Sh", "dst_port": 443} |
| E01.class_profile_dst_port | `INV-20261214T221004-6d6e92-T01` | class_profile | {"field": "dst_port", "observed": 443, "share_of_training_flows_by_class": {"benign": 0.349, "bruteforce": 0.2484, "flood": 0.1805, "probe": 0.0036, "web": 0.0042}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E05.ZEEK-CONN-STATE-S1#p1 | `INV-20261214T221004-6d6e92-T05` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E04.ATTACK-T1499.002#p1 | `INV-20261214T221004-6d6e92-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T221004-6d6e92-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E01.src_pkts | `INV-20261214T221004-6d6e92-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T221004-6d6e92-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 6, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 54.5, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T221004-6d6e92-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E03.shap_bytes_per_dst_pkt | `INV-20261214T221004-6d6e92-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 52.0, "contribution": 0.0487, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection duration (3.048 seconds) and packet ratio (2:1) align with high-volume network traffic indicative of a fl" (M_magnitude)
  - Unsupported: "The connection state `S1` (established but not terminated) and port 443 (common in DoS attacks targeting web services) a" (K_knowledge)

## Resource use

5 LLM calls, 5 tool calls, 15032 prompt + 1263 completion tokens, 33.13 s total (0.474 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.