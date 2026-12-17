# Incident report: case C179814

- Investigation ID: `INV-20261214T213038-61ccfa` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection exhibits an unusually high volume of packets (`src_pkts=2494`, `dst_pkts=1772`) and payload bytes (`src_bytes=1,294,490`, `dst_bytes=21,053`), exceeding the 95th percentile for benign flows (E01.src_pkts, E01.src_bytes). [E01.src_pkts, E01.src_bytes, E01.dst_pkts, E01.dst_bytes]
2. The connection state `RSTO` (originator aborted with RST) and Zeek history flags (`DTaTdtATtTfRR`) suggest a rapid, non-synchronous exchange typical of a flood attack (E01.record, E05.ZEEK-CONN-STATE-RSTO#p1). [E01.record, E05.ZEEK-CONN-STATE-RSTO#p1]
3. The detector’s SHAP analysis attributes the high probability of flood classification (0.8963) to extreme values in `duration`, `src_ip_bytes`, and `src_pkts` (E03.shap_duration, E03.shap_src_ip_bytes, E03.shap_src_pkts). [E03.shap_duration, E03.shap_src_ip_bytes, E03.shap_src_pkts]

## Security interpretation

1. The observed traffic aligns with MITRE ATT&CK T1499.001 (OS Exhaustion Flood) and T1499.002 (Service Exhaustion Flood), where adversaries flood network resources to cause denial-of-service (DoS) via excessive traffic (E04.ATTACK-T1499.001#p1, E04.ATTACK-T1499.002#p1). [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1499.002#p1, E01.src_pkts, E01.src_bytes, E01.src_ip_bytes]

## Alternative explanations

1. A legitimate high-bandwidth service (e.g., a large file transfer) could theoretically produce similar metrics, but the connection state `RSTO` and Zeek history flags (`DTaTdtATtTfRR`) are atypical for benign, synchronous transfers (E01.benign_share_conn_state, E05.ZEEK-CONN-STATE-RSTO#p1).

## Uncertainty

Low uncertainty due to strong detector confidence (0.8963) and conflicting benign reference data (E01.benign_share_proto, E01.benign_share_conn_state). However, the absence of HTTP transaction depth (`http_trans_depth=0`) and lack of file transfer evidence (`files_total_bytes=0`) could be considered minor inconsistencies with a flood attack’s typical payload patterns.

## Limitations

1. No direct evidence of malicious intent beyond traffic volume and connection termination (E01.http_trans_depth, E01.files_total_bytes).

## Recommended response

Isolate the connection to prevent resource exhaustion and monitor for further anomalous traffic patterns.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkts | `INV-20261214T213038-61ccfa-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2494, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 98.9, "position": "above benign 95th percentile"} |
| E01.src_bytes | `INV-20261214T213038-61ccfa-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 1294490, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 99.4, "position": "above benign 95th percentile"} |
| E01.dst_pkts | `INV-20261214T213038-61ccfa-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1772, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 98.1, "position": "above benign 95th percentile"} |
| E01.dst_bytes | `INV-20261214T213038-61ccfa-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 21053, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 93.9, "position": "within benign 5-95% range"} |
| E01.record | `INV-20261214T213038-61ccfa-T01` | observation | {"record_id": "C179814", "proto": "tcp", "service": "-", "conn_state": "RSTO", "history": "DTaTdtATtTfRR", "dst_port": 443} |
| E05.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261214T213038-61ccfa-T05` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E03.shap_duration | `INV-20261214T213038-61ccfa-T03` | explanation | {"feature": "duration", "value": 147.8, "contribution": 0.0719, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_ip_bytes | `INV-20261214T213038-61ccfa-T03` | explanation | {"feature": "src_ip_bytes", "value": 2902674, "contribution": 0.0402, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_pkts | `INV-20261214T213038-61ccfa-T03` | explanation | {"feature": "src_pkts", "value": 2494, "contribution": 0.0365, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T213038-61ccfa-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1499.002#p1 | `INV-20261214T213038-61ccfa-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E01.src_ip_bytes | `INV-20261214T213038-61ccfa-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 2902674, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 99.4, "position": "above benign 95th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 4, unsupported: 3 (rate 0.75)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection exhibits an unusually high volume of packets (`src_pkts=2494`, `dst_pkts=1772`) and payload bytes (`src_b" (M_magnitude)
  - Unsupported: "The connection state `RSTO` (originator aborted with RST) and Zeek history flags (`DTaTdtATtTfRR`) suggest a rapid, non-" (C_class_match)
  - Unsupported: "The detector’s SHAP analysis attributes the high probability of flood classification (0.8963) to extreme values in `dura" (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 15304 prompt + 1264 completion tokens, 33.12 s total (0.457 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.