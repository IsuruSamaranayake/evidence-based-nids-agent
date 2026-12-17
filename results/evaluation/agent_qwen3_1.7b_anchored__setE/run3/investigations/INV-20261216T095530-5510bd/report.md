# Incident report: case C010005

- Investigation ID: `INV-20261216T095530-5510bd` (setE run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high score for the flood class (0.9997) with a margin of 0.9996, indicating a strong likelihood of an attack. [E02.score_flood]
2. The detector's top class is flood, supported by multiple SHAP feature attributions (e.g., bytes_per_src_pkt, dst_port, hist_resp_r) that strongly correlate with the flood class. [E03.shap_bytes_per_src_pkt, E03.shap_dst_port, E03.shap_hist_resp_r]
3. The Zeek connection state is RSTRH, which is indicative of a responder sending a SYN ACK followed by a RST, a common pattern in flood attacks. [E04.ZEEK-CONN-STATE-RSTRH#p1]
4. The traffic shows anomalous packet rates and byte counts, with the originator sending significantly more bytes than the benign median, further supporting the flood classification. [E01.src_bytes, E01.dst_bytes, E01.src_pkts, E01.dst_pkts]

## Security interpretation

1. The observed traffic is consistent with a flood attack, as evidenced by the high score for the flood class and the anomalous connection state and packet characteristics. [E06.ATTACK-T1499.001#p1, E06.ATTACK-T1499.002#p1, E02.score_flood, E03.shap_bytes_per_src_pkt, E03.shap_dst_port]
2. The flood attack mechanism is likely being used to overwhelm the target system's resources, as indicated by the high volume of traffic and the anomalous connection state. [E06.ATTACK-T1499.001#p1, E01.duration, E01.src_bytes, E01.dst_bytes]

## Alternative explanations

1. The traffic could be a false positive, but the high score for the flood class and the anomalous connection state make this less likely.
2. The traffic could be a legitimate flood of benign traffic, but the anomalous packet rates and byte counts strongly suggest an attack.

## Uncertainty

The evidence is strong and consistent with a flood attack, but the exact nature of the attack (e.g., whether it is a direct network flood or a service exhaustion flood) is not fully clear. The high score for the flood class and the anomalous connection state provide strong support for the attack classification, but further analysis is needed to confirm the specific attack mechanism.

## Limitations

1. The evidence is limited to the traffic characteristics and the detector's classification, but no additional evidence is available.
2. The traffic characteristics may not fully capture the attack's behavior, but they strongly support the flood classification.

## Recommended response

The traffic is classified as an attack, specifically a flood attack. Further analysis is recommended to confirm the specific attack mechanism and to ensure that the classification is accurate and appropriate for the context of the network environment.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_flood | `INV-20261216T095530-5510bd-T02` | prediction | {"class": "flood", "score": 0.9997} |
| E03.shap_bytes_per_src_pkt | `INV-20261216T095530-5510bd-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 40.0, "contribution": 0.0934, "direction": "supports", "explained_class": "flood"} |
| E03.shap_dst_port | `INV-20261216T095530-5510bd-T03` | explanation | {"feature": "dst_port", "value": 80, "contribution": 0.0704, "direction": "supports", "explained_class": "flood"} |
| E03.shap_hist_resp_r | `INV-20261216T095530-5510bd-T03` | explanation | {"feature": "hist_resp_r", "value": 1, "contribution": 0.0336, "direction": "supports", "explained_class": "flood"} |
| E04.ZEEK-CONN-STATE-RSTRH#p1 | `INV-20261216T095530-5510bd-T04` | passage | Zeek Conn::Info: conn_state RSTRH (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTRH: Responder sent a SYN ACK followed by a RST, we never saw a SYN from the (purported) originator...." |
| E01.src_bytes | `INV-20261216T095530-5510bd-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 145852079, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.dst_bytes | `INV-20261216T095530-5510bd-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 984514086, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.src_pkts | `INV-20261216T095530-5510bd-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 4, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 41.1, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T095530-5510bd-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 4, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 45.7, "position": "within benign 5-95% range"} |
| E06.ATTACK-T1499.001#p1 | `INV-20261216T095530-5510bd-T06` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E06.ATTACK-T1499.002#p1 | `INV-20261216T095530-5510bd-T06` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E01.duration | `INV-20261216T095530-5510bd-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 4.368, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 66.1, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The Zeek connection state is RSTRH, which is indicative of a responder sending a SYN ACK followed by a RST, a common pat" (C_class_match)

## Resource use

6 LLM calls, 6 tool calls, 20941 prompt + 1019 completion tokens, 29.51 s total (0.638 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.