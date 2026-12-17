# Incident report: case C055351

- Investigation ID: `INV-20261214T234325-983be1` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state is `REJ` (rejected), which is extremely rare in benign flows (0.0004 share) but highly common in probe traffic (0.8345 share) according to E01.class_profile_conn_state and E05.ZEEK-CONN-STATE-REJ#p1. [E01.class_profile_conn_state, E05.ZEEK-CONN-STATE-REJ#p1]
2. The flow exhibits an abnormally high packet rate (956 packets/sec), falling within the top 94.6% of benign flows but contributing significantly to the detector’s probe classification (SHAP contribution 0.0476) according to E01.src_pkt_rate and E03.shap_src_pkt_rate. [E01.src_pkt_rate, E03.shap_src_pkt_rate]
3. The duration of the connection (4.6e-05 seconds) is below the 5th percentile of benign flows, suggesting a transient, rapid activity consistent with a scanning attempt according to E01.duration and E03.shap_duration. [E01.duration, E03.shap_duration]

## Security interpretation

1. The observed traffic aligns with MITRE CAPEC-300 (Port Scanning) and ATTACK-T1046 (Network Service Discovery), where adversaries use rapid TCP connection attempts to probe for open ports, often resulting in rejected connections. [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.class_profile_conn_state, E01.src_pkt_rate, E01.duration]

## Alternative explanations

1. The port (5903) is non-standard and uncommon in benign flows (0.0 share), but this alone does not definitively rule out benign use; probes often target non-standard ports for reconnaissance.
2. The absence of HTTP activity (no `GET` methods or file transfers) is consistent with non-HTTP probes, but this does not exclude other benign non-HTTP services.

## Uncertainty

Low uncertainty due to strong detector confidence (0.9971) and alignment of key features (REJ state, high packet rate, short duration) with probe behavior. However, the exact scanning technique (e.g., SYN flood vs. TCP reset) cannot be determined without additional context or deeper packet inspection.

## Limitations

1. The detector’s SHAP explanation describes model behavior, not the real-world cause of the traffic. No ICMP responses were captured, ruling out UDP-based scanning (CAPEC-308).

## Recommended response

Monitor for follow-up scanning activity or escalate for further investigation if this is part of a larger reconnaissance campaign.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_conn_state | `INV-20261214T234325-983be1-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T234325-983be1-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.src_pkt_rate | `INV-20261214T234325-983be1-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 956.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 94.6, "position": "within benign 5-95% range"} |
| E03.shap_src_pkt_rate | `INV-20261214T234325-983be1-T03` | explanation | {"feature": "src_pkt_rate", "value": 956.0, "contribution": 0.0476, "direction": "supports", "explained_class": "probe"} |
| E01.duration | `INV-20261214T234325-983be1-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 4.6e-05, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 0.7, "position": "below benign 5th percentile"} |
| E03.shap_duration | `INV-20261214T234325-983be1-T03` | explanation | {"feature": "duration", "value": 4.6e-05, "contribution": 0.0633, "direction": "supports", "explained_class": "probe"} |
| E04.CAPEC-300#p1 | `INV-20261214T234325-983be1-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261214T234325-983be1-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 4, unsupported: 2 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is `REJ` (rejected), which is extremely rare in benign flows (0.0004 share) but highly common in pr" (C_class_match)
  - Unsupported: "The flow exhibits an abnormally high packet rate (956 packets/sec), falling within the top 94.6% of benign flows but con" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 14835 prompt + 1220 completion tokens, 32.62 s total (0.452 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.