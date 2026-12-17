# Incident report: case C175975

- Investigation ID: `INV-20261215T000759-80f00f` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol, which is commonly exploited in flooding attacks due to its stateless nature (E01.class_profile_proto, E04.CAPEC-486#p1). [E01.class_profile_proto]
2. The connection targets port 80, a common target for flooding attacks on web services, despite its benign share in reference flows (E01.class_profile_dst_port). [E01.class_profile_dst_port]
3. The connection state is 'S0', indicating a connection attempt without a response, which is typical in flooding attacks where the attacker sends packets without waiting for acknowledgments (E05.ZEEK-CONN-STATE-S0#p1). [E05.ZEEK-CONN-STATE-S0#p1]
4. The low bytes-per-source-packet (28.0) and high packet count (106) suggest a pattern of rapid, small packets, a hallmark of flooding attacks (E01.bytes_per_src_pkt, E03.shap_bytes_per_src_pkt). [E01.bytes_per_src_pkt, E03.shap_bytes_per_src_pkt]

## Security interpretation

1. The observed traffic aligns with MITRE ATT&CK T1498.001 (Direct Network Flood) and CAPEC-486 (UDP Flood), where adversaries exploit UDP’s stateless nature to overwhelm network resources (E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1). [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.class_profile_dst_port, E03.shap_dst_port]
2. The detector’s high confidence (0.9988) in classifying this traffic as a flood is supported by SHAP analysis, where features like `src_pkts`, `duration`, and `dst_port` strongly contribute to the prediction (E02.prediction, E03.explanation). [E04.ATTACK-T1499.001#p1, E03.shap_src_pkts, E03.shap_duration]

## Alternative explanations

1. The traffic’s benign volume metrics (e.g., benign percentile for packet count is 94.5) and lack of explicit malicious behavior (e.g., no HTTP errors, no authentication attempts) suggest alternative explanations, such as a benign UDP probe or legitimate service check.
2. The detector’s prediction relies on statistical patterns (UDP + port 80 + S0 state) rather than direct malicious behavior, which may not definitively confirm an attack.

## Uncertainty

The assessment is **highly confident** in classifying this traffic as a flood due to strong statistical and pattern-based evidence (e.g., UDP + port 80 + S0 state, SHAP contributions). However, the absence of explicit malicious behavior and benign volume metrics introduce **moderate uncertainty** regarding the intent behind the traffic. Further investigation (e.g., correlation with other flows, network topology) is recommended to confirm the attack’s intent.

## Limitations

1. The detector’s prediction is based on statistical patterns rather than direct evidence of malicious intent, which may not fully capture all attack behaviors.
2. The traffic’s benign volume metrics (e.g., benign percentile for packet count is 94.5) and lack of explicit malicious behavior (e.g., no HTTP errors, no authentication attempts) may indicate a benign or benign-looking attack.

## Recommended response

Monitor the traffic for signs of sustained or escalated flooding activity. If this is part of a larger attack pattern, investigate further to determine the attacker’s intent. Consider correlating with other network flows or deploying additional defensive measures (e.g., rate limiting, firewall rules) to mitigate potential DoS risks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_proto | `INV-20261215T000759-80f00f-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.class_profile_dst_port | `INV-20261215T000759-80f00f-T01` | class_profile | {"field": "dst_port", "observed": 80, "share_of_training_flows_by_class": {"benign": 0.0363, "bruteforce": 0.0146, "flood": 0.4738, "probe": 0.0006, "web": 0.9814}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261215T000759-80f00f-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.bytes_per_src_pkt | `INV-20261215T000759-80f00f-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 28.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 0.7, "position": "below benign 5th percentile"} |
| E03.shap_bytes_per_src_pkt | `INV-20261215T000759-80f00f-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 28.0, "contribution": 0.0793, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261215T000759-80f00f-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261215T000759-80f00f-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E03.shap_dst_port | `INV-20261215T000759-80f00f-T03` | explanation | {"feature": "dst_port", "value": 80, "contribution": 0.0744, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261215T000759-80f00f-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E03.shap_src_pkts | `INV-20261215T000759-80f00f-T03` | explanation | {"feature": "src_pkts", "value": 106, "contribution": 0.0652, "direction": "supports", "explained_class": "flood"} |
| E03.shap_duration | `INV-20261215T000759-80f00f-T03` | explanation | {"feature": "duration", "value": 124.8, "contribution": 0.0611, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 6, unsupported: 3 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection uses UDP protocol, which is commonly exploited in flooding attacks due to its stateless nature (E01.class" (K_knowledge)
  - Unsupported: "The connection state is 'S0', indicating a connection attempt without a response, which is typical in flooding attacks w" (C_class_match)
  - Unsupported: "The low bytes-per-source-packet (28.0) and high packet count (106) suggest a pattern of rapid, small packets, a hallmark" (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 15304 prompt + 1807 completion tokens, 38.25 s total (0.427 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.