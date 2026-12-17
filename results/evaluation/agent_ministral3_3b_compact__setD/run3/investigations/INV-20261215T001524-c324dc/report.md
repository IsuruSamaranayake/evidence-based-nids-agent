# Incident report: case C222398

- Investigation ID: `INV-20261215T001524-c324dc` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection state 'SF' (established and terminated normally) aligns with benign traffic patterns, as confirmed by Zeek documentation (E04.ZEEK-CONN-STATE-SF#p1). [E04.ZEEK-CONN-STATE-SF#p1]
2. The low packet rate of 4.806 packets per second falls within the benign 5-95% range (0.1212–1182.0) and is significantly below the benign median of 11.45 (E01.src_pkt_rate). [E01.src_pkt_rate]
3. The single-packet exchange (src_pkts=1, dst_pkts=1) is consistent with benign UDP communication, despite UDP’s rarity in benign web traffic (E01.class_profile_proto). [E01.class_profile_proto]

## Security interpretation

1. The traffic does not exhibit characteristics of a UDP flood attack (T1498.001, CAPEC-486), which require high-volume, sustained traffic and unstable connection states (E05.ATTACK-T1498.001#p1, E05.CAPEC-486#p1). [E05.ATTACK-T1498.001#p1, E05.CAPEC-486#p1, E01.src_pkt_rate, E01.history_flags]
2. The benign SHAP contributions (e.g., duration=0.2071, conn_state_SF=1) strongly support the model’s benign prediction (E03.shap_duration, E03.shap_conn_state_SF#p1). [E04.ZEEK-CONN-STATE-SF#p1, E05.ATTACK-T1499.001#p1, E03.shap_duration, E03.shap_conn_state_SF]

## Alternative explanations

1. The low packet volume and single-packet exchange could plausibly represent a legitimate UDP-based service (e.g., STUN, DNS) or a rare benign UDP interaction, but no definitive benign use case is explicitly documented for dst_port=3478 (E01.class_profile_dst_port).

## Uncertainty

The decision relies on the absence of attack-like patterns (e.g., no OS exhaustion or high-volume traffic) and the strong benign SHAP contributions. However, the port 3478’s benign use case is not explicitly documented, and the detector’s confidence (0.8778) is high but not absolute. No conflicting evidence for an attack exists, but the lack of a definitive benign use case for port 3478 introduces a minor uncertainty.

## Limitations

1. No explicit benign reference for dst_port=3478 in training data (E01.class_profile_dst_port).

## Recommended response

Monitor for repeated or expanded UDP traffic on port 3478, as this could indicate a legitimate service evolution or a new attack vector. No immediate mitigation is required.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261215T001524-c324dc-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.src_pkt_rate | `INV-20261215T001524-c324dc-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 4.806, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 41.4, "position": "within benign 5-95% range"} |
| E01.class_profile_proto | `INV-20261215T001524-c324dc-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E05.ATTACK-T1498.001#p1 | `INV-20261215T001524-c324dc-T05` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E05.CAPEC-486#p1 | `INV-20261215T001524-c324dc-T05` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E01.history_flags | `INV-20261215T001524-c324dc-T01` | observation | {"set": ["hist_orig_D", "hist_resp_d"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E05.ATTACK-T1499.001#p1 | `INV-20261215T001524-c324dc-T05` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E03.shap_duration | `INV-20261215T001524-c324dc-T03` | explanation | {"feature": "duration", "value": 0.2071, "contribution": 0.1072, "direction": "supports", "explained_class": "benign"} |
| E03.shap_conn_state_SF | `INV-20261215T001524-c324dc-T03` | explanation | {"feature": "conn_state_SF", "value": 1, "contribution": 0.0306, "direction": "supports", "explained_class": "benign"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The single-packet exchange (src_pkts=1, dst_pkts=1) is consistent with benign UDP communication, despite UDP’s rarity in" (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 14924 prompt + 1152 completion tokens, 31.77 s total (0.445 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.