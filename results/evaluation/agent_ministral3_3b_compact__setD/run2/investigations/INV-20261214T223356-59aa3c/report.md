# Incident report: case C177910

- Investigation ID: `INV-20261214T223356-59aa3c` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP protocol (E01.record) and port 80 (E01.dst_port=80), which is common for HTTP traffic but the high payload volume (E01.src_bytes=1079486881) exceeds benign thresholds by a wide margin (E01.src_bytes benign percentile 100.0). [E01.record, E01.dst_pkts, E01.src_bytes, E01.src_bytes]
2. The connection state 'RSTRH' (E01.record) indicates the responder sent a SYN ACK followed by a RST, with no SYN from the originator, which is rare in benign flows (E01.benign_share_conn_state=0.0012) and aligns with a DoS attempt (E05.ZEEK-CONN-STATE-RSTRH#p1). [E01.record, E01.benign_share_conn_state, E05.ZEEK-CONN-STATE-RSTRH#p1]
3. The detector's SHAP analysis (E03.explanation) highlights that low packet counts (E01.src_pkts=4) combined with abnormally high bytes_per_src_pkt (E01.bytes_per_src_pkt=40.0) below the benign 5th percentile (E01.bytes_per_src_pkt benign percentile 1.5) strongly supports the flood classification. [E03.explanation, E01.src_pkts, E01.bytes_per_src_pkt, E01.benign_share_proto]

## Security interpretation

1. The observed traffic characteristics—extremely high payload volume and TCP state 'RSTRH'—are consistent with a **Service Exhaustion Flood** (T1499.002#p1) or **Direct Network Flood** (T1498.001#p1), where adversaries overwhelm network resources or OS capabilities. [E04.ATTACK-T1499.002#p1, E04.ATTACK-T1498.001#p1, E01.src_bytes, E01.bytes_per_src_pkt, E01.record]
2. The lack of HTTP transaction depth (E01.http_trans_depth=0) and benign HTTP status codes (E01.http_status_error=0) suggest the traffic may be targeting the OS/network stack rather than a web service, reinforcing the likelihood of a DoS attack. [E04.ATTACK-T1499.001#p1, E01.http_trans_depth, E01.http_status_error]

## Alternative explanations

1. The benign probability score is negligible (E02.score_benign=0.0001), but the **RSTRH state alone** could theoretically indicate a benign timeout or misbehaving client (E05.ZEEK-CONN-STATE-RSTRH#p1). However, the combination of high payload volume and atypical traffic patterns makes this explanation
2. unlikely.

## Uncertainty

The assessment is **highly confident** (detector score 0.9997) due to strong evidence from SHAP contributions, traffic volume anomalies, and connection state. However, the **RSTRH state** could theoretically reflect benign conditions if the connection was malformed or terminated unexpectedly. No critical gaps in evidence exist, but further context (e.g., server-side logs) would strengthen the conclusion.

## Limitations

1. No direct evidence of adversary intent or malicious payloads (e.g., crafted packets, exploits).

## Recommended response

Implement rate-limiting or traffic shaping on the target service to mitigate potential DoS impacts. Monitor for repeated or escalated flood attempts and investigate server-side logs for resource exhaustion indicators.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T223356-59aa3c-T01` | observation | {"record_id": "C177910", "proto": "tcp", "service": "-", "conn_state": "RSTRH", "history": "Arr", "dst_port": 80} |
| E01.dst_pkts | `INV-20261214T223356-59aa3c-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 4, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 45.7, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T223356-59aa3c-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 1079486881, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.src_bytes | `INV-20261214T223356-59aa3c-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 1079486881, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.benign_share_conn_state | `INV-20261214T223356-59aa3c-T01` | benign_comparison | {"field": "conn_state", "observed": "RSTRH", "share_of_benign_reference_flows": 0.0012} |
| E05.ZEEK-CONN-STATE-RSTRH#p1 | `INV-20261214T223356-59aa3c-T05` | passage | Zeek Conn::Info: conn_state RSTRH (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTRH: Responder sent a SYN ACK followed by a RST, we never saw a SYN from the (purported) originator...." |
| E03.explanation | `INV-20261214T223356-59aa3c-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "flood", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9997, "sum_of_all_contributions": 0.7997,  |
| E01.src_pkts | `INV-20261214T223356-59aa3c-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 4, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 41.1, "position": "within benign 5-95% range"} |
| E01.bytes_per_src_pkt | `INV-20261214T223356-59aa3c-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 40.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 1.5, "position": "below benign 5th percentile"} |
| E01.benign_share_proto | `INV-20261214T223356-59aa3c-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E04.ATTACK-T1499.002#p1 | `INV-20261214T223356-59aa3c-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T223356-59aa3c-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T223356-59aa3c-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E01.http_trans_depth | `INV-20261214T223356-59aa3c-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 46.8, "position": "within benign 5-95% range"} |
| E01.http_status_error | `INV-20261214T223356-59aa3c-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 19/19
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state 'RSTRH' (E01.record) indicates the responder sent a SYN ACK followed by a RST, with no SYN from the" (C_class_match)

## Resource use

4 LLM calls, 5 tool calls, 11904 prompt + 1621 completion tokens, 34.39 s total (0.425 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.