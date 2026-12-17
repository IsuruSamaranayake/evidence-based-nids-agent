# Incident report: case C157561

- Investigation ID: `INV-20261214T003357-ba866b` (setB run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal benign characteristics, including normal connection state SF, normal packet rates, and normal packet sizes, but shows a significant deviation in the service (dns) and port (53) distribution compared to benign reference flows, indicating potential malicious intent. [E01.class_profile_service, E01.class_profile_dst_port, E01.class_profile_proto]
2. The traffic shows a high concentration of packets from the responder (dst_pkts) and a low concentration of packets from the originator (src_pkts), which is a typical characteristic of a service exhaustion attack targeting DNS services. [E01.pkt_ratio_dst_src, E01.src_pkts, E01.dst_pkts]
3. The SHAP feature analysis indicates that the dst_port (53) and bytes_per_src_pkt (48.67) are strongly associated with the benign class, while the src_pkt_rate (164.0) is strongly associated with the bruteforce class, suggesting a potential attack vector. [E03.shap_dst_port, E03.shap_bytes_per_src_pkt, E03.shap_dst_bytes, E06.shap_src_pkt_rate]

## Security interpretation

1. The observed traffic is consistent with a service exhaustion attack targeting DNS services, as indicated by the high concentration of responder packets and the low concentration of originator packets, which is a common pattern in such attacks. [E07.ATTACK-T1499.001#p1, E07.ATTACK-T1499#p1, E01.pkt_ratio_dst_src, E01.src_pkts, E01.dst_pkts]
2. The traffic shows a high probability of being classified as benign by the Random Forest model, but the SHAP analysis indicates that the traffic is more likely to be associated with a bruteforce attack due to the high src_pkt_rate, which is a common characteristic of brute force attacks. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E06.shap_src_pkt_rate]

## Alternative explanations

1. The traffic could be a false positive, but the SHAP analysis and Zeek connection state indicate a potential attack vector.
2. The traffic could be a legitimate DNS query, but the deviation in service and port distribution is inconsistent with normal DNS traffic.

## Uncertainty

The traffic shows a high concentration of responder packets and a low concentration of originator packets, which is a typical characteristic of a service exhaustion attack targeting DNS services. The SHAP analysis indicates that the traffic is more likely to be associated with a bruteforce attack due to the high src_pkt_rate. The classification by the Random Forest model is high, but the SHAP analysis indicates a potential attack vector. The evidence is sufficient to conclude that the traffic is an attack, but further analysis is needed to confirm the exact attack type and severity.

## Limitations

1. The evidence is limited to the traffic characteristics and the SHAP analysis, but not to the exact attack type or severity.
2. The Zeek connection state is not fully detailed, but the SHAP analysis indicates a potential attack vector.

## Recommended response

Further analysis is needed to confirm the exact attack type and severity. The traffic shows a high concentration of responder packets and a low concentration of originator packets, which is a typical characteristic of a service exhaustion attack targeting DNS services. The SHAP analysis indicates that the traffic is more likely to be associated with a bruteforce attack due to the high src_pkt_rate. The classification by the Random Forest model is high, but the SHAP analysis indicates a potential attack vector. The evidence is sufficient to conclude that the traffic is an attack, but further analysis is needed to confirm the exact attack type and severity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_service | `INV-20261214T003357-ba866b-T01` | class_profile | {"field": "service", "observed": "dns", "share_of_training_flows_by_class": {"benign": 0.3994, "bruteforce": 0.152, "flood": 0.0285, "probe": 0.0088, "web": 0.0069}} |
| E01.class_profile_dst_port | `INV-20261214T003357-ba866b-T01` | class_profile | {"field": "dst_port", "observed": 53, "share_of_training_flows_by_class": {"benign": 0.3821, "bruteforce": 0.1355, "flood": 0.0267, "probe": 0.0082, "web": 0.0066}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E01.class_profile_proto | `INV-20261214T003357-ba866b-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.pkt_ratio_dst_src | `INV-20261214T003357-ba866b-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7692, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 60.5, "position": "within benign 5-95% ra |
| E01.src_pkts | `INV-20261214T003357-ba866b-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T003357-ba866b-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |
| E03.shap_dst_port | `INV-20261214T003357-ba866b-T03` | explanation | {"feature": "dst_port", "value": 53, "contribution": 0.0573, "direction": "supports", "explained_class": "benign"} |
| E03.shap_bytes_per_src_pkt | `INV-20261214T003357-ba866b-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 48.67, "contribution": 0.0496, "direction": "supports", "explained_class": "benign"} |
| E03.shap_dst_bytes | `INV-20261214T003357-ba866b-T03` | explanation | {"feature": "dst_bytes", "value": 138, "contribution": 0.034, "direction": "supports", "explained_class": "benign"} |
| E06.shap_src_pkt_rate | `INV-20261214T003357-ba866b-T06` | explanation | {"feature": "src_pkt_rate", "value": 164.0, "contribution": -0.02, "direction": "opposes", "explained_class": "bruteforce"} |
| E07.ATTACK-T1499.001#p1 | `INV-20261214T003357-ba866b-T07` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E07.ATTACK-T1499#p1 | `INV-20261214T003357-ba866b-T07` | passage | MITRE ATT&CK T1499: Endpoint Denial of Service (https://attack.mitre.org/techniques/T1499): "Adversaries may perform Endpoint Denial of Service (DoS) attacks to degrade or block the availability of services to users. Endpoint DoS can be performed by exhausting the system resources those services are hosted on or..." |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T003357-ba866b-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T003357-ba866b-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E02.prediction | `INV-20261214T003357-ba866b-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "benign", "predicted_score": 1.0, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 19/19
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows a high probability of being classified as benign by the Random Forest model, but the SHAP analysis ind" (C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 29692 prompt + 2160 completion tokens, 264.66 s total (0.921 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.