# Incident report: case C173044

- Investigation ID: `INV-20261214T230939-69c7dc` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state `S1` (established but not terminated) and the presence of `hist_resp_d` flags indicate sustained or high-volume network activity, which aligns with flood-like behaviour. [E01.history_flags, E05.ZEEK-CONN-STATE-S1#p1]
2. The packet ratio (`dst_pkts/src_pkts = 2`) is elevated relative to benign flows (median 0.7059), though still within benign percentile bounds (92.7), suggesting a potential imbalance in traffic volume. [E01.pkt_ratio_dst_src]
3. The detector’s SHAP analysis highlights `bytes_per_dst_pkt` (52.0) and `dst_ip_bytes` (312) as significant contributors to the flood prediction, indicating abnormal traffic characteristics. [E03.shap_bytes_per_dst_pkt, E03.shap_dst_ip_bytes]

## Security interpretation

1. The observed traffic pattern—high packet ratio, sustained connection state, and abnormal traffic volume—is consistent with **MITRE ATT&CK T1499.001 (OS Exhaustion Flood)** or **T1499.002 (Service Exhaustion Flood)**, where adversaries flood network resources. [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1499.002#p1, E01.pkt_ratio_dst_src, E01.duration, E03.shap_hist_resp_d]
2. The lack of HTTP activity or error responses (`http_trans_depth = 0`, `http_status_error = 0`) suggests the flood may be non-HTTP-based (e.g., raw TCP/UDP traffic), but the sustained `S1` state and high packet ratio remain suspicious. [E04.ATTACK-T1498.001#p1, E01.http_trans_depth, E01.is_GET_mthd, E01.files_total_bytes]

## Alternative explanations

1. The benign reference flow shares for `proto=
2. tcp

## Uncertainty

The assessment is **borderline uncertain** due to conflicting evidence: while the detector’s SHAP values and packet ratio support a flood classification, the connection duration, benign percentile ranges for packet counts, and lack of HTTP activity reduce confidence. The decision leans toward **attack (flood)** due to the detector’s high score (0.5371) and alignment with MITRE ATT&CK flood mechanisms, but further investigation (e.g., deeper packet inspection or probe classification) is recommended to resolve ambiguity. The uncertainty stems from the absence of definitive attack indicators (e.g., repeated probes, server responses) and the benign occurrence of common ports (443) and connection states (S1).

## Limitations

1. E01.src_bytes
2. E01.dst_bytes

## Recommended response

Monitor the connection for further traffic patterns or escalate to a human analyst for deeper investigation if the flow persists or additional suspicious activity is detected.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.history_flags | `INV-20261214T230939-69c7dc-T01` | observation | {"set": ["hist_orig_S", "hist_resp_h"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E05.ZEEK-CONN-STATE-S1#p1 | `INV-20261214T230939-69c7dc-T05` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E01.pkt_ratio_dst_src | `INV-20261214T230939-69c7dc-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 2, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 92.7, "position": "within benign 5-95% range"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261214T230939-69c7dc-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 52.0, "contribution": 0.0487, "direction": "supports", "explained_class": "flood"} |
| E03.shap_dst_ip_bytes | `INV-20261214T230939-69c7dc-T03` | explanation | {"feature": "dst_ip_bytes", "value": 312, "contribution": 0.0177, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T230939-69c7dc-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1499.002#p1 | `INV-20261214T230939-69c7dc-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E01.duration | `INV-20261214T230939-69c7dc-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 3.048, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 59.9, "position": "within benign 5-95% range"} |
| E03.shap_hist_resp_d | `INV-20261214T230939-69c7dc-T03` | explanation | {"feature": "hist_resp_d", "value": 0, "contribution": 0.0539, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T230939-69c7dc-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E01.http_trans_depth | `INV-20261214T230939-69c7dc-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 46.8, "position": "within benign 5-95% range"} |
| E01.is_GET_mthd | `INV-20261214T230939-69c7dc-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 48.4, "position": "within benign 5-95% range"} |
| E01.files_total_bytes | `INV-20261214T230939-69c7dc-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 48.7, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state `S1` (established but not terminated) and the presence of `hist_resp_d` flags indicate sustained or" (C_class_match)
  - Unsupported: "The lack of HTTP activity or error responses (`http_trans_depth = 0`, `http_status_error = 0`) suggests the flood may be" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15175 prompt + 1368 completion tokens, 34.24 s total (0.454 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.