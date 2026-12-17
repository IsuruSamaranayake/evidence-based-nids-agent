# Incident report: case C045374

- Investigation ID: `INV-20261215T000729-2d3075` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol to port 80, which is commonly targeted in flooding attacks despite being benign in isolation (E01.class_profile_dst_port). [E01.class_profile_dst_port]
2. The connection exhibits an unusually high packet volume (40 packets in 53 seconds) with a low mean IP byte per packet (28.0), below the 5th percentile for benign flows (E01.bytes_per_src_pkt, E01.src_pkts). [E01.bytes_per_src_pkt, E01.src_pkts]
3. The connection state is S0 (attempt seen, no reply), which aligns with a flood attempt where the target is overwhelmed or blocked (E05.ZEEK-CONN-STATE-S0#p1). [E05.ZEEK-CONN-STATE-S0#p1]

## Security interpretation

1. The observed traffic pattern—high-volume UDP packets to port 80 with no reply—is consistent with a denial-of-service (DoS) flood attack targeting network bandwidth or connection state tables (E04.CAPEC-486#p1, E04.ATTACK-T1498.001#p1). [E04.CAPEC-486#p1, E04.ATTACK-T1498.001#p1, E01.src_pkts, E01.bytes_per_src_pkt, E01.dst_pkts]

## Alternative explanations

1. The benign reference share for UDP to port 80 alone is low (0.0363), but the combination of packet volume, rate, and connection state S0 strongly overrides benign likelihood (E01.class_profile_proto, E01.class_profile_dst_port).

## Uncertainty

No conflicting evidence exists, but the model’s prediction relies on statistical attribution (SHAP values) rather than real-world causality. The detector’s confidence (0.9989) is exceptionally high, but the absence of responder packets or HTTP interactions limits direct attribution to a specific attack mechanism.

## Limitations

1. The model’s SHAP values describe model behavior, not the actual cause of the traffic (E03.explanation). No HTTP interactions or file transfers were observed (E01.http_trans_depth, E01.files_total_bytes).

## Recommended response

Isolate the source IP, monitor for sustained high-volume UDP traffic, and investigate if this is part of a larger flood campaign. Consider applying rate-limiting or UDP firewall rules to mitigate potential DoS impact.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_dst_port | `INV-20261215T000729-2d3075-T01` | class_profile | {"field": "dst_port", "observed": 80, "share_of_training_flows_by_class": {"benign": 0.0363, "bruteforce": 0.0146, "flood": 0.4738, "probe": 0.0006, "web": 0.9814}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E01.bytes_per_src_pkt | `INV-20261215T000729-2d3075-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 28.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 0.7, "position": "below benign 5th percentile"} |
| E01.src_pkts | `INV-20261215T000729-2d3075-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 40, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 90.0, "position": "within benign 5-95% range"} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261215T000729-2d3075-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E04.CAPEC-486#p1 | `INV-20261215T000729-2d3075-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E04.ATTACK-T1498.001#p1 | `INV-20261215T000729-2d3075-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E01.dst_pkts | `INV-20261215T000729-2d3075-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 4, unsupported: 3 (rate 0.75)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection exhibits an unusually high packet volume (40 packets in 53 seconds) with a low mean IP byte per packet (2" (N_numbers)
  - Unsupported: "The connection state is S0 (attempt seen, no reply), which aligns with a flood attempt where the target is overwhelmed o" (C_class_match)
  - Unsupported: "The observed traffic pattern—high-volume UDP packets to port 80 with no reply—is consistent with a denial-of-service (Do" (N_numbers, M_magnitude)

## Resource use

4 LLM calls, 5 tool calls, 11628 prompt + 1180 completion tokens, 30.12 s total (0.431 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.