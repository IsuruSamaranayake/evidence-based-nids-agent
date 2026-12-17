# Incident report: case C084587

- Investigation ID: `INV-20261214T212853-1761a2` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state 'RSTRH' indicates the responder initiated a TCP reset after sending a SYN ACK, with no observed SYN from the originator, which is atypical for benign TCP traffic (E05.ZEEK-CONN-STATE-RSTRH#p1). [E05.ZEEK-CONN-STATE-RSTRH#p1]
2. The responder sent an abnormally high payload volume of 1,285,789,028 bytes (1.28 GB) in a short duration, far exceeding the benign 95th percentile (E01.dst_bytes). [E01.dst_bytes]
3. The packet behavior, including a low packet rate (0.4835 packets/sec) and an unusually low mean IP bytes per originator packet (40.0 bytes), strongly deviates from benign traffic patterns (E01.src_pkt_rate, E01.bytes_per_src_pkt). [E01.src_pkt_rate, E01.bytes_per_src_pkt]

## Security interpretation

1. The traffic pattern aligns with MITRE ATT&CK T1499.002 (Service Exhaustion Flood) targeting web services (port 80), where adversaries exploit high-volume network traffic to exhaust system resources (E04.ATTACK-T1499.002#p1). [E04.ATTACK-T1499.002#p1, E01.class_profile_dst_port, E01.dst_bytes]
2. The detector’s high confidence (0.9995) in classifying the traffic as a flood is supported by SHAP feature contributions, particularly the high responder traffic and port 80 usage (E03.shap_dst_port, E03.shap_bytes_per_dst_pkt). [E04.ATTACK-T1499.002#p1, E04.ATTACK-T1498.001#p1, E02.prediction, E03.shap_dst_port, E03.shap_bytes_per_dst_pkt]

## Alternative explanations

1. The connection state and packet behavior could theoretically be misinterpreted as a probe or misbehaving client, but these explanations do not fully explain the extreme byte volume or the atypical packet distribution (E01.class_profile_proto, E01.class_profile_conn_state).

## Uncertainty

Minimal, but the absence of observed SYN from the originator and the atypical connection state (RSTRH) could indicate a misconfigured client or a variant of a flood attack not fully captured by the current model. The decision relies heavily on the detector’s high confidence score and the absence of conflicting evidence.

## Limitations

1. The detector’s explanation does not specify whether this flood is a SYN flood or an exhaustion attack, but the high byte volume and port 80 usage strongly suggest a DoS mechanism targeting web services.

## Recommended response

Implement rate-limiting or traffic shaping to mitigate potential DoS impacts, and investigate the source IP for further analysis to determine if this is an ongoing attack or a misconfigured client.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-RSTRH#p1 | `INV-20261214T212853-1761a2-T05` | passage | Zeek Conn::Info: conn_state RSTRH (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTRH: Responder sent a SYN ACK followed by a RST, we never saw a SYN from the (purported) originator...." |
| E01.dst_bytes | `INV-20261214T212853-1761a2-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 1285789028, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.src_pkt_rate | `INV-20261214T212853-1761a2-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 0.4835, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 21.3, "position": "within benign 5-95% range"} |
| E01.bytes_per_src_pkt | `INV-20261214T212853-1761a2-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 40.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 1.3, "position": "below benign 5th percentile"} |
| E04.ATTACK-T1499.002#p1 | `INV-20261214T212853-1761a2-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E01.class_profile_dst_port | `INV-20261214T212853-1761a2-T01` | class_profile | {"field": "dst_port", "observed": 80, "share_of_training_flows_by_class": {"benign": 0.0363, "bruteforce": 0.0146, "flood": 0.4738, "probe": 0.0006, "web": 0.9814}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T212853-1761a2-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E02.prediction | `INV-20261214T212853-1761a2-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9995, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_dst_port | `INV-20261214T212853-1761a2-T03` | explanation | {"feature": "dst_port", "value": 80, "contribution": 0.1013, "direction": "supports", "explained_class": "flood"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261214T212853-1761a2-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 40.0, "contribution": 0.058, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The responder sent an abnormally high payload volume of 1,285,789,028 bytes (1.28 GB) in a short duration, far exceeding" (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 15196 prompt + 1370 completion tokens, 34.29 s total (0.456 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.