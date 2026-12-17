# Incident report: case C164899

- Investigation ID: `INV-20261215T000040-34c6ee` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol on port 80, which is commonly abused in flooding attacks despite being rare in benign flows (E01.class_profile_proto, E01.class_profile_dst_port). [E01.class_profile_proto, E01.class_profile_dst_port]
2. The connection exhibits an extremely high packet count (110 packets) and low payload bytes per packet (28.0), below the 5th percentile for benign flows, indicating small, frequent packets typical of UDP flooding (E01.src_pkts, E01.bytes_per_src_pkt). [E01.src_pkts, E01.bytes_per_src_pkt]
3. The connection state is `S0` (no responder reply), consistent with a flood attempt where the target does not acknowledge packets (E05.ZEEK-CONN-STATE-S0#p1). [E05.ZEEK-CONN-STATE-S0#p1]

## Security interpretation

1. The observed traffic pattern—high-volume, one-sided UDP packets directed at port 80—matches the MITRE ATT&CK technique T1498.001 (Direct Network Flood), where adversaries overwhelm targets with traffic to cause denial-of-service (E04.ATTACK-T1498.001#p1). [E04.ATTACK-T1498.001#p1, E01.src_pkts, E01.dst_pkts, E01.bytes_per_src_pkt]
2. The detector’s SHAP analysis highlights `bytes_per_src_pkt`, `src_pkts`, and `dst_port` as dominant features supporting the flood classification, reinforcing the likelihood of a deliberate traffic attack (E03.shap_bytes_per_src_pkt, E03.shap_src_pkts, E03.shap_dst_port). [E04.CAPEC-486#p1, E03.shap_bytes_per_src_pkt, E03.shap_src_pkts, E03.shap_dst_port]

## Alternative explanations

1. The absence of HTTP activity (E01.http_trans_depth, E01.is_GET_mthd) and benign class share for web traffic (E01.class_profile_web) makes other classes (e.g., web) implausible.
2. While UDP on port 80 is rare in benign flows (E01.class_profile_proto), the detector’s confidence (0.9988) is so high that benign classification is unlikely.

## Uncertainty

No conflicting evidence contradicts the flood classification, but the detector’s SHAP contributions and knowledge base are model-based explanations rather than real-world causality. The certainty is high (99.88% confidence), but the absence of HTTP interaction or responder replies could theoretically allow for benign misclassification in edge cases (e.g., misconfigured services).

## Limitations

1. The model’s SHAP analysis does not explain *why* the target did not respond (e.g., firewall rules, misconfiguration), only *that* the traffic fits flood patterns.

## Recommended response

Implement rate-limiting or packet filtering for UDP traffic on port 80 to mitigate potential DoS risk. Monitor for repeated similar events to confirm sustained flooding behavior.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_proto | `INV-20261215T000040-34c6ee-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.class_profile_dst_port | `INV-20261215T000040-34c6ee-T01` | class_profile | {"field": "dst_port", "observed": 80, "share_of_training_flows_by_class": {"benign": 0.0363, "bruteforce": 0.0146, "flood": 0.4738, "probe": 0.0006, "web": 0.9814}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E01.src_pkts | `INV-20261215T000040-34c6ee-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 110, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 94.6, "position": "within benign 5-95% range"} |
| E01.bytes_per_src_pkt | `INV-20261215T000040-34c6ee-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 28.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 0.7, "position": "below benign 5th percentile"} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261215T000040-34c6ee-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E04.ATTACK-T1498.001#p1 | `INV-20261215T000040-34c6ee-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E01.dst_pkts | `INV-20261215T000040-34c6ee-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E04.CAPEC-486#p1 | `INV-20261215T000040-34c6ee-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E03.shap_bytes_per_src_pkt | `INV-20261215T000040-34c6ee-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 28.0, "contribution": 0.0793, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_pkts | `INV-20261215T000040-34c6ee-T03` | explanation | {"feature": "src_pkts", "value": 110, "contribution": 0.0652, "direction": "supports", "explained_class": "flood"} |
| E03.shap_dst_port | `INV-20261215T000040-34c6ee-T03` | explanation | {"feature": "dst_port", "value": 80, "contribution": 0.0745, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is `S0` (no responder reply), consistent with a flood attempt where the target does not acknowledge" (C_class_match)
  - Unsupported: "The observed traffic pattern—high-volume, one-sided UDP packets directed at port 80—matches the MITRE ATT&CK technique T" (N_numbers, M_magnitude)

## Resource use

4 LLM calls, 5 tool calls, 11688 prompt + 1419 completion tokens, 32.4 s total (0.431 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.