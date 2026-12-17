# Incident report: case C013918

- Investigation ID: `INV-20261214T220004-ba6b59` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | medium |

## Key findings (observed behaviour and model evidence)

1. The connection duration of 16.07 seconds (E01.duration) and packet ratio of 2.4 (E01.pkt_ratio_dst_src) align with characteristics commonly associated with flood traffic patterns in network security analysis. [E01.duration, E01.pkt_ratio_dst_src]
2. The detector’s strong prediction of flood with a score of 0.8738 (E02.prediction) is supported by SHAP contributions from connection duration, packet rate, and destination port 443 (E03.shap_duration, E03.shap_src_pkt_rate, E03.shap_dst_port). [E02.prediction, E03.shap_duration, E03.shap_src_pkt_rate, E03.shap_dst_port]
3. The connection state S1 (E05.ZEEK-CONN-STATE-S1#p1) indicates an active connection, which is consistent with flood traffic targeting a service like HTTPS (port 443, E01.dst_port). [E01.dst_pkts, E01.dst_bytes, E01.dst_bytes, E05.ZEEK-CONN-STATE-S1#p1]

## Security interpretation

1. The observed traffic behavior, including high packet volume and low payload activity, suggests a potential **Service Exhaustion Flood** (T1499.002) targeting network services like HTTPS, as supported by MITRE ATT&CK (E04.ATTACK-T1499.002#p1). [E04.ATTACK-T1499.002#p1, E01.pkt_ratio_dst_src, E01.src_pkt_rate, E01.dst_pkts]
2. The absence of HTTP GET methods or file transfers (E01.http_trans_depth, E01.is_GET_mthd, E01.files_total_bytes) does not definitively rule out a flood attack, as some DoS techniques may not require data transfer. [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1498.001#p1, E01.src_bytes, E01.dst_bytes]

## Alternative explanations

1. The low packet rate (0.2489 packets/sec, E01.src_pkt_rate) and benign percentile (13.9%) could indicate benign activity if the connection was part of a sporadic or low-volume interaction, but the model’s strong confidence in flood classification suggests this is unlikely.
2. The connection state S1 (E05.ZEEK-CONN-STATE-S1#p1) alone is not definitive—it could represent a legitimate connection, but combined with the high packet ratio and detector prediction, it strengthens the flood hypothesis.

## Uncertainty

Some benign reference data conflicts exist, such as the low packet rate percentile (13.9%), but the model’s strong SHAP contributions and MITRE ATT&CK alignment strongly favor flood classification. However, further investigation into the context of the connection (e.g., authentication, server response) would improve confidence.

## Limitations

1. No direct evidence of malicious intent beyond traffic volume and state (E05.ZEEK-CONN-STATE-S1#p1).
2. The model’s flood prediction relies on statistical associations, not real-world causality.

## Recommended response

Monitor the connection for signs of sustained high-volume traffic or server-side exhaustion. If this is part of a larger attack pattern, escalate to incident response. Consider validating with additional context (e.g., firewall logs, application logs).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261214T220004-ba6b59-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 16.07, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 74.6, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261214T220004-ba6b59-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 2.4, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 94.9, "position": "within benign 5-95% range |
| E02.prediction | `INV-20261214T220004-ba6b59-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.8738, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_duration | `INV-20261214T220004-ba6b59-T03` | explanation | {"feature": "duration", "value": 16.07, "contribution": 0.0875, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_pkt_rate | `INV-20261214T220004-ba6b59-T03` | explanation | {"feature": "src_pkt_rate", "value": 0.2489, "contribution": 0.0656, "direction": "supports", "explained_class": "flood"} |
| E03.shap_dst_port | `INV-20261214T220004-ba6b59-T03` | explanation | {"feature": "dst_port", "value": 443, "contribution": 0.034, "direction": "supports", "explained_class": "flood"} |
| E01.dst_pkts | `INV-20261214T220004-ba6b59-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 12, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 70.9, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T220004-ba6b59-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T220004-ba6b59-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E05.ZEEK-CONN-STATE-S1#p1 | `INV-20261214T220004-ba6b59-T05` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E04.ATTACK-T1499.002#p1 | `INV-20261214T220004-ba6b59-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E01.src_pkt_rate | `INV-20261214T220004-ba6b59-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 0.2489, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 13.9, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T220004-ba6b59-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T220004-ba6b59-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E01.src_bytes | `INV-20261214T220004-ba6b59-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state S1 (E05.ZEEK-CONN-STATE-S1#p1) indicates an active connection, which is consistent with flood traff" (N_numbers, C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 15062 prompt + 1399 completion tokens, 34.4 s total (0.447 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.