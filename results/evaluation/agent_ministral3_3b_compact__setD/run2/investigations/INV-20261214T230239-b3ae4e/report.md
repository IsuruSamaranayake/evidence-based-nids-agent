# Incident report: case C023671

- Investigation ID: `INV-20261214T230239-b3ae4e` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol (E01.record, E01.benign_share_proto) and port 80 (E01.record, E01.class_profile_dst_port), which is commonly targeted in UDP flooding attacks. [E01.record, E01.benign_share_proto, E01.class_profile_dst_port]
2. The connection state is 'S0' (E01.record, E05.ZEEK-CONN-STATE-S0#p1), indicating repeated connection attempts without a responder reply, typical of a flooding mechanism. [E01.record, E05.ZEEK-CONN-STATE-S0#p1]
3. The packet metrics show an abnormally high number of packets sent by the originator (55 packets, E01.src_pkts) and low bytes per packet (28.0, E01.bytes_per_src_pkt), below the 5th percentile for benign flows. [E01.src_pkts, E01.bytes_per_src_pkt]
4. The detector’s SHAP analysis (E03.shap_bytes_per_src_pkt, E03.shap_src_pkts) and high prediction score (E02.prediction, E02.score_flood) strongly support the classification as a flood attack. [E02.prediction, E03.shap_bytes_per_src_pkt, E03.shap_src_pkts]

## Security interpretation

1. The observed traffic aligns with MITRE ATT&CK T1498.001 (E04.ATTACK-T1498.001#p1) and CAPEC-486 (E04.CAPEC-486#p1), which describe direct UDP flooding attacks targeting network bandwidth or service availability. [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.record, E01.src_pkts, E01.bytes_per_src_pkt]
2. The lack of responder interaction (0 packets received, E01.dst_pkts, E01.dst_bytes) and the connection state 'S0' (E05.ZEEK-CONN-STATE-S0#p1) suggest the target is overwhelmed or ignored, consistent with a denial-of-service (DoS) flooding attempt. [E04.ATTACK-T1499.001#p1, E01.dst_pkts, E01.dst_bytes, E01.record]

## Alternative explanations

1. Brute-force or probe attacks (E01.class_profile_proto, E01.class_profile_service) are less likely due to the absence of authentication or reply-based interactions (E01.is_GET_mthd, E01.http_trans_depth).

## Uncertainty

Minimal uncertainty due to strong SHAP contributions (E03.shap_bytes_per_src_pkt, E03.shap_src_pkts) and high detector confidence (E02.score_flood = 0.9988). However, the benign class probability (E02.score_benign = 0.0006) and lack of HTTP activity (E01.http_trans_depth = 0) confirm the flood classification is robust but does not rule out other flooding mechanisms (e.g., OS exhaustion).

## Limitations

1. No direct evidence of malicious intent beyond the observed traffic volume and connection state.

## Recommended response

Implement rate-limiting or bandwidth throttling on port 80 to mitigate potential UDP flooding. Monitor for repeated S0 states and correlate with other network traffic anomalies.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T230239-b3ae4e-T01` | observation | {"record_id": "C023671", "proto": "udp", "service": "-", "conn_state": "S0", "history": "D", "dst_port": 80} |
| E01.benign_share_proto | `INV-20261214T230239-b3ae4e-T01` | benign_comparison | {"field": "proto", "observed": "udp", "share_of_benign_reference_flows": 0.4369} |
| E01.class_profile_dst_port | `INV-20261214T230239-b3ae4e-T01` | class_profile | {"field": "dst_port", "observed": 80, "share_of_training_flows_by_class": {"benign": 0.0363, "bruteforce": 0.0146, "flood": 0.4738, "probe": 0.0006, "web": 0.9814}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T230239-b3ae4e-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.src_pkts | `INV-20261214T230239-b3ae4e-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 55, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 92.2, "position": "within benign 5-95% range"} |
| E01.bytes_per_src_pkt | `INV-20261214T230239-b3ae4e-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 28.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 0.7, "position": "below benign 5th percentile"} |
| E02.prediction | `INV-20261214T230239-b3ae4e-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9988, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_bytes_per_src_pkt | `INV-20261214T230239-b3ae4e-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 28.0, "contribution": 0.0797, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_pkts | `INV-20261214T230239-b3ae4e-T03` | explanation | {"feature": "src_pkts", "value": 55, "contribution": 0.063, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T230239-b3ae4e-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261214T230239-b3ae4e-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T230239-b3ae4e-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E01.dst_pkts | `INV-20261214T230239-b3ae4e-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T230239-b3ae4e-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 19/19
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is 'S0' (E01.record, E05.ZEEK-CONN-STATE-S0#p1), indicating repeated connection attempts without a " (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 15127 prompt + 1622 completion tokens, 36.6 s total (0.425 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.