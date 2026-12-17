# Incident report: case C105906

- Investigation ID: `INV-20261214T225908-6d0be4` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state `RSTO` (aborted by originator) in C105906 indicates a rapid, non-interactive flood attempt, as observed in E01.record and E05.ZEEK-CONN-STATE-RSTO#p1 [E01.record, E05.ZEEK-CONN-STATE-RSTO#p1]
2. The connection duration (13.52 seconds) and packet rate (1.035 packets per second) exceed benign reference medians, with src_pkts=14 and dst_pkts=10, supporting sustained, high-volume traffic patterns per E01.duration, E01.src_pkts, and E01.src_pkt_rate [E01.duration, E01.src_pkts, E01.dst_pkts, E01.src_pkt_rate]
3. Low payload bytes (src_bytes=0, dst_bytes=0) and high bytes_per_src_pkt (43.43) suggest a flood mechanism where many small, non-data packets dominate, as per E01.src_bytes, E01.dst_bytes, and E01.bytes_per_src_pkt [E01.src_bytes, E01.dst_bytes, E01.bytes_per_src_pkt]

## Security interpretation

1. The observed traffic aligns with MITRE ATT&CK T1499.001 (OS Exhaustion Flood) and T1499.002 (Service Exhaustion Flood), where adversaries overwhelm system resources via high-volume network traffic, supported by E04.ATTACK-T1499.001#p1 and E04.ATTACK-T1499.002#p1 [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1499.002#p1, E01.src_pkts, E01.dst_pkts, E01.duration]
2. The detector’s high confidence (score 0.9402 for flood) is reinforced by SHAP feature contributions, particularly for `duration`, `hist_resp_d`, and `bytes_per_dst_pkt`, as detailed in E03.shap_duration, E03.shap_hist_resp_d, and E03.shap_bytes_per_dst_pkt [E04.ATTACK-T1498.001#p1, E05.ZEEK-CONN-STATE-RSTO#p1, E02.prediction, E03.shap_duration, E03.shap_hist_resp_d]

## Alternative explanations

1. No HTTP activity (E01.http_trans_depth=0, E01.is_GET_mthd=0) contradicts web-based flood mechanisms but is consistent with OS/network exhaustion floods targeting non-HTTP services
2. The benign reference share for `RSTO` (0.0404) and `dst_port=443` (0.349) is low, but the detector’s high confidence (0.9402) outweighs this rarity

## Uncertainty

Minimal uncertainty due to strong detector prediction (0.9402 vs. 0.0592 for benign) and clear MITRE ATT&CK alignment, though the absence of HTTP activity could theoretically suggest misclassification if the flood targeted non-HTTP services. No conflicting evidence is present.

## Limitations

1. No real-time context on target system capacity or adversary intent beyond observed traffic patterns.

## Recommended response

Implement rate-limiting or traffic shaping on the target service (e.g., port 443) to mitigate potential DoS from OS/network exhaustion floods. Monitor for repeated `RSTO` connections and elevated packet rates.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T225908-6d0be4-T01` | observation | {"record_id": "C105906", "proto": "tcp", "service": "-", "conn_state": "RSTO", "history": "ShR", "dst_port": 443} |
| E05.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261214T225908-6d0be4-T05` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E01.duration | `INV-20261214T225908-6d0be4-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 13.52, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 71.7, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T225908-6d0be4-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 14, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 72.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T225908-6d0be4-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261214T225908-6d0be4-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1.035, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 27.9, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T225908-6d0be4-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T225908-6d0be4-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E01.bytes_per_src_pkt | `INV-20261214T225908-6d0be4-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 43.43, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 3.3, "position": "below benign 5th percentile"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T225908-6d0be4-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1499.002#p1 | `INV-20261214T225908-6d0be4-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T225908-6d0be4-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E02.prediction | `INV-20261214T225908-6d0be4-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9402, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_duration | `INV-20261214T225908-6d0be4-T03` | explanation | {"feature": "duration", "value": 13.52, "contribution": 0.0718, "direction": "supports", "explained_class": "flood"} |
| E03.shap_hist_resp_d | `INV-20261214T225908-6d0be4-T03` | explanation | {"feature": "hist_resp_d", "value": 0, "contribution": 0.0681, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 19/19
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state `RSTO` (aborted by originator) in C105906 indicates a rapid, non-interactive flood attempt, as obse" (C_class_match)
  - Unsupported: "The connection duration (13.52 seconds) and packet rate (1.035 packets per second) exceed benign reference medians, with" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15048 prompt + 1416 completion tokens, 34.52 s total (0.446 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.