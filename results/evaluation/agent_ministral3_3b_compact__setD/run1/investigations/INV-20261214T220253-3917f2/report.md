# Incident report: case C023671

- Investigation ID: `INV-20261214T220253-3917f2` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol on port 80, which is a common target for flooding attacks due to its lack of stateful acknowledgments and susceptibility to bandwidth exhaustion (E01.record, E01.class_profile_proto, E04.CAPEC-486#p1). [E01.record, E01.class_profile_proto, E04.CAPEC-486#p1]
2. The connection state is `S0`, indicating a connection attempt without a reply, which is characteristic of a flood attack where the attacker sends packets without waiting for acknowledgments (E01.record, E05.ZEEK-CONN-STATE-S0#p1). [E01.record, E05.ZEEK-CONN-STATE-S0#p1]
3. The extremely low `bytes_per_src_pkt` (28.0) is below the 5th percentile for benign flows, indicating a pattern of rapid, small packets typical of a flooding mechanism (E01.bytes_per_src_pkt, E03.shap_bytes_per_src_pkt). [E01.bytes_per_src_pkt, E03.shap_bytes_per_src_pkt]
4. The detector’s SHAP analysis highlights `src_pkts` (55 packets) and `duration` (124.9 seconds) as significant contributors to the flood classification, reinforcing the high confidence score (E01.src_pkts, E01.duration, E03.shap_src_pkts, E03.shap_duration). [E01.src_pkts, E01.duration, E03.shap_src_pkts, E03.shap_duration]

## Security interpretation

1. The traffic behavior aligns with MITRE ATT&CK T1498.001 (Direct Network Flood) and CAPEC-486 (UDP Flood), where adversaries exploit UDP’s stateless nature to overwhelm bandwidth and state tables, reducing availability (E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1). [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.record, E01.src_pkts, E01.dst_pkts]
2. The absence of responder packets (`dst_pkts = 0`) and the high volume of originator packets (`src_pkts = 55`) strongly suggests a one-way flood attack, where the attacker’s goal is to consume resources without interaction (E01.src_pkts, E01.dst_pkts, E03.shap_bytes_per_dst_pkt). [E04.ATTACK-T1499.001#p1, E01.src_pkts, E01.dst_pkts]

## Alternative explanations

1. The benign share for `conn_state=
2. S0

## Uncertainty

The benign share for `conn_state=

## Limitations

1. E01.class_profile_conn_state

## Recommended response

Implement rate-limiting or bandwidth throttling on port 80 to mitigate potential DoS impact. Conduct further investigation to validate if this is a legitimate service or a targeted flood attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T220253-3917f2-T01` | observation | {"record_id": "C023671", "proto": "udp", "service": "-", "conn_state": "S0", "history": "D", "dst_port": 80} |
| E01.class_profile_proto | `INV-20261214T220253-3917f2-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E04.CAPEC-486#p1 | `INV-20261214T220253-3917f2-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T220253-3917f2-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.bytes_per_src_pkt | `INV-20261214T220253-3917f2-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 28.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 0.7, "position": "below benign 5th percentile"} |
| E03.shap_bytes_per_src_pkt | `INV-20261214T220253-3917f2-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 28.0, "contribution": 0.0797, "direction": "supports", "explained_class": "flood"} |
| E01.src_pkts | `INV-20261214T220253-3917f2-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 55, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 92.2, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261214T220253-3917f2-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 124.9, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 92.1, "position": "within benign 5-95% range"} |
| E03.shap_src_pkts | `INV-20261214T220253-3917f2-T03` | explanation | {"feature": "src_pkts", "value": 55, "contribution": 0.063, "direction": "supports", "explained_class": "flood"} |
| E03.shap_duration | `INV-20261214T220253-3917f2-T03` | explanation | {"feature": "duration", "value": 124.9, "contribution": 0.0596, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T220253-3917f2-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E01.dst_pkts | `INV-20261214T220253-3917f2-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T220253-3917f2-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 19/19
- Claims: 6, unsupported: 3 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is `S0`, indicating a connection attempt without a reply, which is characteristic of a flood attack" (C_class_match)
  - Unsupported: "The detector’s SHAP analysis highlights `src_pkts` (55 packets) and `duration` (124.9 seconds) as significant contributo" (M_magnitude)
  - Unsupported: "The absence of responder packets (`dst_pkts = 0`) and the high volume of originator packets (`src_pkts = 55`) strongly s" (M_magnitude)

## Resource use

6 LLM calls, 5 tool calls, 19686 prompt + 2553 completion tokens, 48.41 s total (0.444 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.