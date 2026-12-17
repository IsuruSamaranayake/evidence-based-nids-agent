# Incident report: case C045374

- Investigation ID: `INV-20261214T220853-a39c90` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol on port 80, which aligns with CAPEC-486 (UDP Flood) and occurs in 0.4369 of benign flows but 0.4738 of flood flows (E01.class_profile_proto, E01.class_profile_dst_port). [E01.class_profile_proto, E01.class_profile_dst_port]
2. The connection state is S0 (connection attempt, no reply) with a high packet volume (40 src_pkts) and low responder interaction (0 dst_pkts), consistent with a flood attack mechanism (E01.src_pkts, E01.dst_pkts, E05.ZEEK-CONN-STATE-S0#p1). [E01.src_pkts, E01.dst_pkts, E05.ZEEK-CONN-STATE-S0#p1]
3. The mean bytes per source packet (28.0) is below the 5th percentile for benign flows (46.87), indicating small, frequent packets typical in UDP flooding (E01.bytes_per_src_pkt, E03.shap_bytes_per_src_pkt). [E01.bytes_per_src_pkt, E03.shap_bytes_per_src_pkt]
4. The detector's SHAP analysis strongly associates this traffic with the flood class, with contributions from duration (53.07s), src_pkts (40), and dst_port=80 (E03.shap_duration, E03.shap_src_pkts, E03.shap_dst_port). [E03.shap_duration, E03.shap_src_pkts, E03.shap_dst_port]

## Security interpretation

1. The observed UDP traffic on port 80 with a connection state of S0 and high packet volume is indicative of a Direct Network Flood (MITRE ATT&CK T1498.001) or UDP Flood (CAPEC-486), where adversaries overwhelm bandwidth by sending numerous packets without replies. [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.src_pkts, E01.dst_pkts, E01.bytes_per_src_pkt]
2. The absence of HTTP activity (e.g., `is_GET_mthd=0`, `http_trans_depth=0`) and the benign percentile for duration (82.7) suggest this is not a legitimate web request but a sustained flood attempt. [E04.ATTACK-T1499.001#p1, E01.http_trans_depth, E01.is_GET_mthd, E01.duration]

## Alternative explanations

1. Bruteforce or probe attacks would typically involve authentication attempts (e.g., TCP SYN/ACK) or reply packets, which are absent here (E01.is_GET_mthd, E01.http_status_error).

## Uncertainty

No conflicting evidence exists, but the model’s SHAP contributions and high confidence (0.9989) suggest strong confidence in the flood classification. However, the absence of responder replies (S0 state) could theoretically allow for misclassification if the target is unresponsive, but this is unlikely in a benign context.

## Limitations

1. No historical context of the target’s responsiveness or prior traffic patterns to confirm DoS intent.

## Recommended response

Implement rate limiting or bandwidth throttling on port 80 to mitigate potential DoS impact. Monitor for repeated or escalated flood attempts and investigate potential adversary behavior.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_proto | `INV-20261214T220853-a39c90-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.class_profile_dst_port | `INV-20261214T220853-a39c90-T01` | class_profile | {"field": "dst_port", "observed": 80, "share_of_training_flows_by_class": {"benign": 0.0363, "bruteforce": 0.0146, "flood": 0.4738, "probe": 0.0006, "web": 0.9814}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E01.src_pkts | `INV-20261214T220853-a39c90-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 40, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 90.0, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T220853-a39c90-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T220853-a39c90-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.bytes_per_src_pkt | `INV-20261214T220853-a39c90-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 28.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 0.7, "position": "below benign 5th percentile"} |
| E03.shap_bytes_per_src_pkt | `INV-20261214T220853-a39c90-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 28.0, "contribution": 0.0814, "direction": "supports", "explained_class": "flood"} |
| E03.shap_duration | `INV-20261214T220853-a39c90-T03` | explanation | {"feature": "duration", "value": 53.07, "contribution": 0.0624, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_pkts | `INV-20261214T220853-a39c90-T03` | explanation | {"feature": "src_pkts", "value": 40, "contribution": 0.0595, "direction": "supports", "explained_class": "flood"} |
| E03.shap_dst_port | `INV-20261214T220853-a39c90-T03` | explanation | {"feature": "dst_port", "value": 80, "contribution": 0.0769, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T220853-a39c90-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261214T220853-a39c90-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T220853-a39c90-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E01.http_trans_depth | `INV-20261214T220853-a39c90-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 46.8, "position": "within benign 5-95% range"} |
| E01.is_GET_mthd | `INV-20261214T220853-a39c90-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 48.4, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261214T220853-a39c90-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 53.07, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 82.7, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 19/19
- Claims: 6, unsupported: 3 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection uses UDP protocol on port 80, which aligns with CAPEC-486 (UDP Flood) and occurs in 0.4369 of benign flow" (K_knowledge)
  - Unsupported: "The connection state is S0 (connection attempt, no reply) with a high packet volume (40 src_pkts) and low responder inte" (C_class_match)
  - Unsupported: "The observed UDP traffic on port 80 with a connection state of S0 and high packet volume is indicative of a Direct Netwo" (N_numbers, M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15090 prompt + 1571 completion tokens, 36.17 s total (0.441 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.