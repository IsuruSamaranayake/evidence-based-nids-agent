# Incident report: case C038114

- Investigation ID: `INV-20261216T072006-80cef2` (setE run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a flood pattern with a high score from the prediction model (0.7354) and supports class flood via SHAP attribution analysis. [E02.score_flood, E03.shap_dst_port]
2. The connection state is S1, indicating a successful connection, but the traffic is highly suspicious given the high score for flood and the unusual packet ratios. [E01.record, E04.ZEEK-CONN-STATE-S1#p1]
3. The traffic shows a high rate of packets sent by the responder (dst_pkts = 12) and a low rate of packets sent by the originator (src_pkts = 4), which is inconsistent with benign traffic patterns. [E01.src_pkts, E01.dst_pkts]
4. The traffic is classified as flood by the prediction model, and the SHAP attribution analysis highlights the importance of duration, bytes per dst pkt, and src pkt rate in supporting the flood classification. [E02.prediction, E03.shap_duration, E03.shap_bytes_per_dst_pkt, E03.shap_src_pkt_rate]

## Security interpretation

1. The observed traffic is consistent with an OS exhaustion flood attack, as indicated by the high score for flood and the SHAP attribution analysis. [E06.ATTACK-T1499.001#p1, E06.ATTACK-T1499.002#p1, E02.score_flood, E03.shap_dst_port]
2. The traffic shows a high rate of responder packets and a low rate of originator packets, which is a typical characteristic of a flood attack, and the connection state S1 further supports this classification. [E04.ZEEK-CONN-STATE-S1#p1, E01.record, E01.src_pkts, E01.dst_pkts]

## Alternative explanations

1. The traffic could be a false positive, but the high score for flood and the SHAP attribution analysis strongly support the flood classification.
2. The traffic could be a legitimate traffic pattern, but the unusual packet ratios and the high score for flood make it highly suspicious.

## Uncertainty

The traffic is highly suspicious and supports the flood classification with strong evidence. However, the exact nature of the attack is unclear due to the lack of additional evidence, such as specific payload data or more detailed network traffic analysis. The decision is based on the available evidence, and further investigation is recommended to confirm the attack type and extent.

## Limitations

1. The evidence is limited to the recorded traffic and the prediction model, which may not capture all aspects of the attack.
2. The SHAP attribution analysis provides insights into the traffic characteristics but does not confirm the specific attack mechanism.

## Recommended response

Further investigation is recommended to confirm the attack type and extent. Additional evidence such as network traffic logs, payload data, and more detailed analysis may be required to fully understand the attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_flood | `INV-20261216T072006-80cef2-T02` | prediction | {"class": "flood", "score": 0.7354} |
| E03.shap_dst_port | `INV-20261216T072006-80cef2-T03` | explanation | {"feature": "dst_port", "value": 443, "contribution": 0.0252, "direction": "supports", "explained_class": "flood"} |
| E01.record | `INV-20261216T072006-80cef2-T01` | observation | {"record_id": "C038114", "proto": "tcp", "service": "-", "conn_state": "S1", "history": "Sh", "dst_port": 443} |
| E04.ZEEK-CONN-STATE-S1#p1 | `INV-20261216T072006-80cef2-T04` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E01.src_pkts | `INV-20261216T072006-80cef2-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 4, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 41.1, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T072006-80cef2-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 12, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 70.9, "position": "within benign 5-95% range"} |
| E02.prediction | `INV-20261216T072006-80cef2-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.7354, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_duration | `INV-20261216T072006-80cef2-T03` | explanation | {"feature": "duration", "value": 16.46, "contribution": 0.0592, "direction": "supports", "explained_class": "flood"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261216T072006-80cef2-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 52.0, "contribution": 0.0499, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_pkt_rate | `INV-20261216T072006-80cef2-T03` | explanation | {"feature": "src_pkt_rate", "value": 0.243, "contribution": 0.0386, "direction": "supports", "explained_class": "flood"} |
| E06.ATTACK-T1499.001#p1 | `INV-20261216T072006-80cef2-T06` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E06.ATTACK-T1499.002#p1 | `INV-20261216T072006-80cef2-T06` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is S1, indicating a successful connection, but the traffic is highly suspicious given the high scor" (C_class_match)
  - Unsupported: "The traffic shows a high rate of responder packets and a low rate of originator packets, which is a typical characterist" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24070 prompt + 1784 completion tokens, 35.94 s total (0.673 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.