# Incident report: case C027204

- Investigation ID: `INV-20261214T092238-935d33` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol (E01.record, E01.benign_share_proto), which occurs in 0.4369 of benign reference flows (E01.benign_share_proto). [E01.record, E01.benign_share_proto]
2. The connection is in the SF (Source-First) state (E01.record, E01.benign_share_conn_state), which occurs in 0.7175 of benign reference flows (E01.benign_share_conn_state). [E01.record, E01.benign_share_conn_state]
3. The connection duration of 0.1161 seconds falls within the benign 5-95% range [0.000422, 225.4] seconds (E01.duration). [E01.duration]

## Security interpretation

1. The observed traffic aligns with legitimate UDP-based services, such as VoIP or STUN/TURN protocols (E01.class_profile_dst_port), which use port 3478 (E01.class_profile_dst_port). [E05.CAPEC-486#p1, E01.class_profile_dst_port]
2. The low packet volume (1 packet sent by originator, 1 by responder) and benign packet rate (8.537 packets per second) contradict typical flood behavior (E01.src_pkts, E01.dst_pkts, E01.src_pkt_rate). [E05.ATTACK-T1498.001#p1, E05.ATTACK-T1499.001#p1, E01.src_pkts, E01.dst_pkts, E01.src_pkt_rate]

## Alternative explanations

1. The SHAP analysis shows that the presence of `hist_resp_d` (E03.shap_hist_resp_d) and `conn_state_SF` (E03.shap_conn_state_SF) strongly support benign classification, opposing flood likelihood (E06.shap_hist_resp_d, E06.shap_conn_state_SF).
2. The detector’s weak support for flood (score 0.019) is primarily due to low packet volume and benign traffic characteristics, not a definitive attack pattern.

## Uncertainty

The decision is supported by strong benign evidence but conflicts with the detector’s weak flood prediction (0.019). The case lacks sufficient high-volume or malicious traffic indicators to conclusively rule out a flood, but the low packet exchange and benign port/state strongly suggest benign activity. **Human review is recommended for full confidence.**

## Limitations

1. The detector’s SHAP contributions do not provide real-world causality but model-based attribution (E03.explanation, E06.explanation).
2. The benign prediction (0.8677) is high but does not fully exclude flood-like behavior due to overlapping benign/flood profiles in the training data (E01.class_profile_proto, E01.class_profile_conn_state).

## Recommended response

Monitor the connection for additional traffic or escalate if further benign activity is observed. No immediate mitigation is required, but the case should be reviewed for completeness.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T092238-935d33-T01` | observation | {"record_id": "C027204", "proto": "udp", "service": "-", "conn_state": "SF", "history": "Dd", "dst_port": 3478} |
| E01.benign_share_proto | `INV-20261214T092238-935d33-T01` | benign_comparison | {"field": "proto", "observed": "udp", "share_of_benign_reference_flows": 0.4369} |
| E01.benign_share_conn_state | `INV-20261214T092238-935d33-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.duration | `INV-20261214T092238-935d33-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1161, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 37.2, "position": "within benign 5-95% range"} |
| E05.CAPEC-486#p1 | `INV-20261214T092238-935d33-T05` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E01.class_profile_dst_port | `INV-20261214T092238-935d33-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |
| E05.ATTACK-T1498.001#p1 | `INV-20261214T092238-935d33-T05` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E05.ATTACK-T1499.001#p1 | `INV-20261214T092238-935d33-T05` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E01.src_pkts | `INV-20261214T092238-935d33-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 1, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 8.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T092238-935d33-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261214T092238-935d33-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 8.537, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 46.6, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The low packet volume (1 packet sent by originator, 1 by responder) and benign packet rate (8.537 packets per second) co" (M_magnitude)

## Resource use

6 LLM calls, 6 tool calls, 19741 prompt + 1304 completion tokens, 36.98 s total (1.246 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.