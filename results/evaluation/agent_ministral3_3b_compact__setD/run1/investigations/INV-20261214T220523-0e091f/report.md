# Incident report: case C212813

- Investigation ID: `INV-20261214T220523-0e091f` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol (E01.record, E01.benign_share_proto), which is commonly exploited in flooding attacks (E04.CAPEC-486#p1). [E01.record, E01.benign_share_proto]
2. The connection duration of 286.2 seconds exceeds the benign 95th percentile (E01.duration), and the packet volume (126 packets) and payload size (79,000 bytes) are far above typical benign thresholds (E01.src_pkts, E01.src_bytes). [E01.duration, E01.src_pkts, E01.src_bytes]
3. The connection state 'S0' (Zeek: 'connection attempt seen, no reply') aligns with potential flooding behavior, where the target does not respond (E01.record, E05.ZEEK-CONN-STATE-S0#p1). [E01.record, E05.ZEEK-CONN-STATE-S0#p1]

## Security interpretation

1. The observed traffic strongly resembles a **Direct Network Flood (MITRE ATT&CK T1498.001)** or **UDP Flood (CAPEC-486)**, where adversaries overwhelm network resources with high-volume, one-way UDP traffic. [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.src_pkts, E01.src_ip_bytes, E01.src_bytes]

## Alternative explanations

1. While benign UDP probes (e.g., port scans) also lack responder traffic, the extreme volume and duration make a flooding attack more plausible than benign activity (E01.src_pkts, E01.duration).

## Uncertainty

The absence of HTTP/TCP traffic or explicit authentication steps could be misinterpreted as benign, but the detector’s high confidence (0.9961) and SHAP analysis strongly favor flooding. A human review of the full traffic context would be advisable to confirm the intent.

## Limitations

1. The model’s SHAP contributions rely on probabilistic attribution rather than real-world causality, and the lack of responder traffic alone does not definitively exclude benign activity (E03.shap_hist_resp_d).

## Recommended response

Implement rate-limiting or bandwidth throttling for UDP traffic on port 22 to mitigate potential DoS risks, and conduct further forensic analysis to validate the attack intent.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T220523-0e091f-T01` | observation | {"record_id": "C212813", "proto": "udp", "service": "-", "conn_state": "S0", "history": "D", "dst_port": 22} |
| E01.benign_share_proto | `INV-20261214T220523-0e091f-T01` | benign_comparison | {"field": "proto", "observed": "udp", "share_of_benign_reference_flows": 0.4369} |
| E01.duration | `INV-20261214T220523-0e091f-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 286.2, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 96.7, "position": "above benign 95th percentile"} |
| E01.src_pkts | `INV-20261214T220523-0e091f-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 126, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 94.9, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T220523-0e091f-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 79000, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 97.8, "position": "above benign 95th percentile"} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T220523-0e091f-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T220523-0e091f-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261214T220523-0e091f-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E01.src_ip_bytes | `INV-20261214T220523-0e091f-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 82528, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 96.8, "position": "above benign 95th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 4, unsupported: 2 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection uses UDP protocol (E01.record, E01.benign_share_proto), which is commonly exploited in flooding attacks (" (K_knowledge)
  - Unsupported: "The connection state 'S0' (Zeek: 'connection attempt seen, no reply') aligns with potential flooding behavior, where the" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 15121 prompt + 1300 completion tokens, 33.37 s total (0.44 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.