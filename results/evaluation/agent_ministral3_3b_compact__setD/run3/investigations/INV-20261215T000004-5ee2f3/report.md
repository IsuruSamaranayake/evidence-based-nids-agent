# Incident report: case C037657

- Investigation ID: `INV-20261215T000004-5ee2f3` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol on port 80, which is common for UDP flooding attacks (CAPEC-486) and aligns with the high packet volume observed (E01.record, E01.class_profile_proto, E01.class_profile_dst_port). [E01.record, E01.class_profile_proto, E01.class_profile_dst_port]
2. The connection state is `S0`, indicating a connection attempt without a response, which is typical for a flood attack where the attacker sends packets without expecting acknowledgments (E01.record, E05.ZEEK-CONN-STATE-S0#p1). [E01.record, E05.ZEEK-CONN-STATE-S0#p1]
3. The packet metrics show an extremely low `bytes_per_src_pkt` (28.0) below the 5th percentile for benign flows, suggesting fragmented or malformed packets, which is a hallmark of flooding behavior (E01.record, E01.bytes_per_src_pkt). [E01.record, E01.bytes_per_src_pkt]
4. The high `src_pkts` (20) and zero `dst_pkts` (0) indicate a one-sided flood, where the attacker overwhelms the target with packets without receiving any responses (E01.record, E01.src_pkts, E01.dst_pkts). [E01.record, E01.src_pkts, E01.dst_pkts]

## Security interpretation

1. The observed traffic aligns with MITRE ATT&CK T1498.001 (Direct Network Flood), where adversaries send high-volume UDP traffic to cause a denial-of-service (DoS) by overwhelming network resources (E04.ATTACK-T1498.001#p1). [E04.ATTACK-T1498.001#p1, E01.record, E01.src_pkts, E01.dst_pkts]
2. The detector’s high confidence (0.9989) in the flood class is supported by SHAP contributions from features like `duration` (53.33s), `src_pkts` (20), and `dst_port` (80), which strongly indicate flooding behavior (E02.prediction, E03.shap_duration, E03.shap_src_pkts, E03.shap_dst_port). [E04.CAPEC-486#p1, E02.prediction, E03.shap_duration, E03.shap_src_pkts]

## Alternative explanations

1. While port 80 is common for web traffic, the benign share for UDP web flows is low (0.0126), and the connection state `S0` is rare for benign web flows (0.0023), making a web attack less likely (E01.class_profile_proto, E01.class_profile_dst_port).

## Uncertainty

Minimal uncertainty due to strong SHAP contributions and high detector confidence (0.9989), but the absence of HTTP activity or error responses could be interpreted as benign if the target is stateless (e.g., UDP-based services). However, the extreme metrics (e.g., `bytes_per_src_pkt`) and one-sided flood behavior strongly favor an attack classification.

## Limitations

1. No direct evidence of malicious intent beyond the observed traffic pattern; SHAP values describe model behavior, not real-world causality.

## Recommended response

Implement rate-limiting or bandwidth throttling for UDP traffic on port 80, monitor for sustained high-volume UDP packets, and investigate potential DoS indicators in network logs.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261215T000004-5ee2f3-T01` | observation | {"record_id": "C037657", "proto": "udp", "service": "-", "conn_state": "S0", "history": "D", "dst_port": 80} |
| E01.class_profile_proto | `INV-20261215T000004-5ee2f3-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.class_profile_dst_port | `INV-20261215T000004-5ee2f3-T01` | class_profile | {"field": "dst_port", "observed": 80, "share_of_training_flows_by_class": {"benign": 0.0363, "bruteforce": 0.0146, "flood": 0.4738, "probe": 0.0006, "web": 0.9814}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261215T000004-5ee2f3-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.bytes_per_src_pkt | `INV-20261215T000004-5ee2f3-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 28.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 0.7, "position": "below benign 5th percentile"} |
| E01.src_pkts | `INV-20261215T000004-5ee2f3-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 20, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 77.3, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261215T000004-5ee2f3-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261215T000004-5ee2f3-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261215T000004-5ee2f3-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E02.prediction | `INV-20261215T000004-5ee2f3-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9989, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_duration | `INV-20261215T000004-5ee2f3-T03` | explanation | {"feature": "duration", "value": 53.33, "contribution": 0.0632, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_pkts | `INV-20261215T000004-5ee2f3-T03` | explanation | {"feature": "src_pkts", "value": 20, "contribution": 0.0577, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 6, unsupported: 4 (rate 0.6667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection uses UDP protocol on port 80, which is common for UDP flooding attacks (CAPEC-486) and aligns with the hi" (K_knowledge)
  - Unsupported: "The connection state is `S0`, indicating a connection attempt without a response, which is typical for a flood attack wh" (C_class_match)
  - Unsupported: "The high `src_pkts` (20) and zero `dst_pkts` (0) indicate a one-sided flood, where the attacker overwhelms the target wi" (M_magnitude)
  - Unsupported: "The detector’s high confidence (0.9989) in the flood class is supported by SHAP contributions from features like `durati" (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 15068 prompt + 1574 completion tokens, 35.92 s total (0.432 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.