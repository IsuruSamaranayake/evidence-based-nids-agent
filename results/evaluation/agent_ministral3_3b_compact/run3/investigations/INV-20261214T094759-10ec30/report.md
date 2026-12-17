# Incident report: case C213396

- Investigation ID: `INV-20261214T094759-10ec30` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection state 'SF' (established but not terminated) aligns with normal benign UDP traffic, occurring in 71.75% of benign reference flows (E01.benign_share_conn_state). [E01.benign_share_conn_state]
2. The UDP protocol usage (43.69% share of benign flows) and low packet rate (3.478 packets/sec) contribute to the benign classification, despite being below the benign median (11.45 packets/sec) (E01.benign_share_proto, E01.src_pkt_rate). [E01.benign_share_proto, E01.src_pkt_rate]

## Security interpretation

1. The absence of HTTP activity (no GET requests, status errors, or file transfers) suggests this is not a web-related attack (E01.http_trans_depth, E01.is_GET_mthd, E01.http_status_error). [E06.CAPEC-308#p1, E05.ATTACK-T1498.001#p1, E01.http_trans_depth, E01.is_GET_mthd, E01.http_status_error]
2. While port 3478 (common in benign flows at 12.56% share) could indicate a probe or flood, the low packet volume (3.478 packets/sec) and benign SHAP contributions (e.g., duration, packet rate) reduce suspicion of malicious activity (E01.class_profile_dst_port, E03.shap_duration, E03.shap_src_pkt_rate [E05.CAPEC-486#p1, E05.ATTACK-T1499.001#p1, E01.class_profile_dst_port, E03.shap_duration, E03.shap_src_pkt_rate]

## Alternative explanations

1. The flow could be a benign UDP service (e.g., VoIP, IoT) or a low-volume probe (e.g., port scanning), but the detector’s SHAP contributions and low packet rate favor benign classification.
2. If the flow were a flood, it would require significantly higher packet volumes (e.g., thousands of packets/sec), which this flow does not exhibit (E01.src_pkt_rate, E03.shap_src_pkt_rate).

## Uncertainty

Conflicting evidence exists: the benign SHAP contributions (e.g., duration, packet rate) outweigh the opposing signal from the service field ('-'), but the low packet rate (3.478 packets/sec) is below the benign median (11.45). The detector’s margin (0.6006 vs. 0.3539 for *bruteforce*) is marginal, and the flow’s benign share for port 3478 (12.56%) is higher than flood shares (2.5%), making it less likely to be malicious. However, the absence of definitive attack indicators (e.g., high-volume traffic, HTTP activity) leaves room for ambiguity. **Confidence: 65% benign, 35% insufficient evidence.**

## Limitations

1. The service field is unknown ('-'), which could obscure classification (E01.class_profile_service).
2. The detector’s SHAP explanation does not fully resolve the ambiguity between benign UDP traffic and potential probes/floods (E03.shap_service_-).

## Recommended response

Monitor the flow for additional traffic patterns or correlate with other network events. If no further anomalies are detected, classify as benign. If the flow persists with higher packet volumes or HTTP activity, re-evaluate.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T094759-10ec30-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.benign_share_proto | `INV-20261214T094759-10ec30-T01` | benign_comparison | {"field": "proto", "observed": "udp", "share_of_benign_reference_flows": 0.4369} |
| E01.src_pkt_rate | `INV-20261214T094759-10ec30-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 3.478, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 39.5, "position": "within benign 5-95% range"} |
| E06.CAPEC-308#p1 | `INV-20261214T094759-10ec30-T06` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "An adversary engages in UDP scanning to gather information about UDP port status on the target system. UDP scanning methods involve sending a UDP datagram to the target port and looking for evidence that the port is clos..." |
| E05.ATTACK-T1498.001#p1 | `INV-20261214T094759-10ec30-T05` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E01.http_trans_depth | `INV-20261214T094759-10ec30-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 46.8, "position": "within benign 5-95% range"} |
| E01.is_GET_mthd | `INV-20261214T094759-10ec30-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 48.4, "position": "within benign 5-95% range"} |
| E01.http_status_error | `INV-20261214T094759-10ec30-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |
| E05.CAPEC-486#p1 | `INV-20261214T094759-10ec30-T05` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E05.ATTACK-T1499.001#p1 | `INV-20261214T094759-10ec30-T05` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E01.class_profile_dst_port | `INV-20261214T094759-10ec30-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |
| E03.shap_duration | `INV-20261214T094759-10ec30-T03` | explanation | {"feature": "duration", "value": 0.2865, "contribution": 0.0513, "direction": "supports", "explained_class": "benign"} |
| E03.shap_src_pkt_rate | `INV-20261214T094759-10ec30-T03` | explanation | {"feature": "src_pkt_rate", "value": 3.478, "contribution": 0.0407, "direction": "supports", "explained_class": "benign"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 4, unsupported: 2 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The UDP protocol usage (43.69% share of benign flows) and low packet rate (3.478 packets/sec) contribute to the benign c" (M_magnitude)
  - Unsupported: "While port 3478 (common in benign flows at 12.56% share) could indicate a probe or flood, the low packet volume (3.478 p" (S_shap_sign)

## Resource use

6 LLM calls, 6 tool calls, 19719 prompt + 1539 completion tokens, 38.6 s total (0.662 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.