# Incident report: case C124842

- Investigation ID: `INV-20261215T001556-480222` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection state 'SF' (established but not terminated) aligns with benign network traffic, as documented in Zeek Conn::Info (E04.ZEEK-CONN-STATE-SF#p1). [E04.ZEEK-CONN-STATE-SF#p1]
2. The UDP protocol usage (E01.record) occurs in 0.4369 of benign reference flows (E01.benign_share_proto), and the destination port 3478 is commonly used for legitimate services like STUN/TURN (E01.class_profile_dst_port). [E01.record, E01.benign_share_proto, E01.class_profile_dst_port]
3. The low packet exchange (2 packets each way) and balanced packet ratio (0.6667) are within benign 5-95% ranges (E01.src_pkts, E01.dst_pkts, E01.pkt_ratio_dst_src). [E01.src_pkts, E01.dst_pkts, E01.pkt_ratio_dst_src]

## Security interpretation

1. The observed traffic resembles legitimate UDP-based communication, such as VoIP or IoT protocols, rather than an attack mechanism like a UDP flood (E01.class_profile_dst_port, E05.CAPEC-486#p1). [E05.CAPEC-486#p1, E01.class_profile_dst_port]
2. The SHAP analysis (E03.explanation) supports benign classification, with contributions from low packet rate (E03.shap_src_pkt_rate), connection duration (E03.shap_duration), and responder activity (E03.shap_hist_resp_d). [E05.ATTACK-T1498.001#p1, E05.ATTACK-T1499.001#p1, E03.explanation, E03.shap_src_pkt_rate, E03.shap_duration]

## Alternative explanations

1. A potential but unlikely alternative is a brief, non-malicious UDP exchange for IoT or VoIP services, given the port 3478 usage and benign SHAP contributions.

## Uncertainty

No conflicting evidence exists, but the short duration and low packet volume alone do not rule out a benign UDP exchange for specialized protocols. The model confidence (0.8685) is high, but real-world context (e.g., application-layer inspection) could further validate this assessment.

## Limitations

1. No HTTP or application-layer inspection data was available (E01.http_trans_depth, E01.files_total_bytes).

## Recommended response

Monitor for repeated or prolonged UDP traffic on port 3478, but no immediate action is required for this single benign exchange.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261215T001556-480222-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.record | `INV-20261215T001556-480222-T01` | observation | {"record_id": "C124842", "proto": "udp", "service": "-", "conn_state": "SF", "history": "Dd", "dst_port": 3478} |
| E01.benign_share_proto | `INV-20261215T001556-480222-T01` | benign_comparison | {"field": "proto", "observed": "udp", "share_of_benign_reference_flows": 0.4369} |
| E01.class_profile_dst_port | `INV-20261215T001556-480222-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |
| E01.src_pkts | `INV-20261215T001556-480222-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261215T001556-480222-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261215T001556-480222-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.6667, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 39.3, "position": "within benign 5-95% ra |
| E05.CAPEC-486#p1 | `INV-20261215T001556-480222-T05` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E05.ATTACK-T1498.001#p1 | `INV-20261215T001556-480222-T05` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E05.ATTACK-T1499.001#p1 | `INV-20261215T001556-480222-T05` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E03.explanation | `INV-20261215T001556-480222-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "benign", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.8685, "sum_of_all_contributions": 0.6685, |
| E03.shap_src_pkt_rate | `INV-20261215T001556-480222-T03` | explanation | {"feature": "src_pkt_rate", "value": 6.115, "contribution": 0.1071, "direction": "supports", "explained_class": "benign"} |
| E03.shap_duration | `INV-20261215T001556-480222-T03` | explanation | {"feature": "duration", "value": 0.3261, "contribution": 0.1215, "direction": "supports", "explained_class": "benign"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The low packet exchange (2 packets each way) and balanced packet ratio (0.6667) are within benign 5-95% ranges (E01.src_" (M_magnitude)

## Resource use

4 LLM calls, 5 tool calls, 11577 prompt + 1075 completion tokens, 28.89 s total (0.445 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.