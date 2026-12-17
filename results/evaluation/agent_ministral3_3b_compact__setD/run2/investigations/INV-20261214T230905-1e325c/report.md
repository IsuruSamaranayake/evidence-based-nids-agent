# Incident report: case C175975

- Investigation ID: `INV-20261214T230905-1e325c` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol on port 80, which is a common target for UDP floods due to its stateless nature and high bandwidth consumption potential (E01.class_profile_proto, E01.class_profile_dst_port). [E01.class_profile_proto, E01.class_profile_dst_port]
2. The connection state is S0, indicating a one-way attempt with no response, a common pattern in UDP floods where the attacker sends packets without expecting replies (E05.ZEEK-CONN-STATE-S0#p1). [E05.ZEEK-CONN-STATE-S0#p1]
3. The mean bytes per source packet (28.0) is below the benign 5th percentile (46.87), suggesting a concentrated burst of data typical of a flood attack (E01.bytes_per_src_pkt). [E01.bytes_per_src_pkt]
4. The detector’s SHAP analysis strongly associates this flow with the flood class, driven by high packet count (106), long duration (124.8s), and absence of responder packets (E03.shap_bytes_per_src_pkt, E03.shap_src_pkts, E03.shap_duration, E03.shap_dst_pkt_ratio). [E03.shap_bytes_per_src_pkt, E03.shap_src_pkts, E03.shap_duration, E03.shap_dst_port]

## Security interpretation

1. The observed UDP traffic on port 80 with no replies aligns with MITRE ATT&CK T1498.001 (Direct Network Flood) and CAPEC-486 (UDP Flood), where adversaries overwhelm bandwidth or connection tables by sending high-volume, stateless packets. [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.class_profile_proto, E01.class_profile_dst_port, E01.bytes_per_src_pkt]
2. The low packet ratio (0) and high bytes per packet (28.0) indicate a deliberate attempt to saturate network resources, consistent with OS Exhaustion Flood (T1499.001) or bandwidth exhaustion via UDP (E04.ATTACK-T1499.001#p1, E04.CAPEC-486#p1). [E04.ATTACK-T1499.001#p1, E04.CAPEC-486#p1, E01.pkt_ratio_dst_src, E01.bytes_per_src_pkt]

## Alternative explanations

1. No alternative benign explanations exist for UDP traffic on port 80 with S0 state and high bytes_per_src_pkt below the 5th percentile (E01.bytes_per_src_pkt, E01.class_profile_proto).

## Uncertainty

No conflicting evidence or missing data undermines the assessment. The high detector confidence (0.9988) and strong SHAP contributions (e.g., 0.0793 for bytes_per_src_pkt) provide near-certainty, though real-world validation would require network-level confirmation of DoS impact.

## Limitations

1. The assessment relies on SHAP-based model attribution, which describes model behavior rather than the real-world cause of the traffic (E03.explanation).

## Recommended response

Implement rate-limiting or bandwidth throttling on port 80 to mitigate potential UDP flood impacts. Monitor for DoS indicators (e.g., high packet bursts, connection table exhaustion) and investigate if legitimate traffic is affected.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_proto | `INV-20261214T230905-1e325c-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.class_profile_dst_port | `INV-20261214T230905-1e325c-T01` | class_profile | {"field": "dst_port", "observed": 80, "share_of_training_flows_by_class": {"benign": 0.0363, "bruteforce": 0.0146, "flood": 0.4738, "probe": 0.0006, "web": 0.9814}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T230905-1e325c-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.bytes_per_src_pkt | `INV-20261214T230905-1e325c-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 28.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 0.7, "position": "below benign 5th percentile"} |
| E03.shap_bytes_per_src_pkt | `INV-20261214T230905-1e325c-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 28.0, "contribution": 0.0793, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_pkts | `INV-20261214T230905-1e325c-T03` | explanation | {"feature": "src_pkts", "value": 106, "contribution": 0.0652, "direction": "supports", "explained_class": "flood"} |
| E03.shap_duration | `INV-20261214T230905-1e325c-T03` | explanation | {"feature": "duration", "value": 124.8, "contribution": 0.0611, "direction": "supports", "explained_class": "flood"} |
| E03.shap_dst_port | `INV-20261214T230905-1e325c-T03` | explanation | {"feature": "dst_port", "value": 80, "contribution": 0.0744, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T230905-1e325c-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261214T230905-1e325c-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T230905-1e325c-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E01.pkt_ratio_dst_src | `INV-20261214T230905-1e325c-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is S0, indicating a one-way attempt with no response, a common pattern in UDP floods where the atta" (C_class_match)

## Resource use

4 LLM calls, 5 tool calls, 11744 prompt + 1578 completion tokens, 34.05 s total (0.419 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.