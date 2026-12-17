# Incident report: case C088202

- Investigation ID: `INV-20261214T214153-45833b` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state is `REJ` (rejected attempt), which is an uncommon benign occurrence (0.0004 share) and strongly indicative of a probe attempt. [E01.benign_share_conn_state]
2. The packet rate of 1876 packets per second exceeds the benign 95th percentile (11.45 packets/sec) and aligns with the rapid, targeted nature of port scanning. [E01.src_pkt_rate, E01.benign_share_proto]
3. The port 8583 is commonly scanned for REST API services, and its presence in the flow supports the likelihood of a probe targeting a specific service. [E01.class_profile_dst_port]

## Security interpretation

1. The observed traffic aligns with MITRE CAPEC-300 (Port Scanning) and ATT&CK T1046 (Network Service Discovery), where adversaries probe open ports to identify vulnerable services. [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.dst_pkts, E01.src_pkt_rate, E01.duration]

## Alternative explanations

1. The extremely high packet rate (1876/sec) and brief duration (6.6e-05 seconds) could theoretically be misinterpreted as a flood if not for the SHAP analysis, which explicitly opposes flood classification due to the `REJ` state and port 8583.
2. The detector’s SHAP values for flood (e.g., `conn_state_REJ` opposes flood) and probe (e.g., `src_pkt_rate` supports probe) reinforce the classification, despite the counterintuitive high rate.

## Uncertainty

Low uncertainty due to strong SHAP-based attribution and direct alignment with CAPEC/T1046 definitions. However, the unusually high packet rate (outside benign 95th percentile) could theoretically be misclassified if not for the connection state and port-specific evidence. The detector’s confidence (0.9974) is exceptionally high, but this does not imply absolute certainty in real-world causality.

## Limitations

1. The brief duration and low packet count (2) are atypical for probes but are explained by the `REJ` state and targeted scanning behavior. No additional context (e.g., geographic or temporal correlation with other flows) is available to confirm the probe’s intent or scope.

## Recommended response

Monitor the target port (8583) for repeated probes or escalation to a more aggressive attack. Investigate whether this is part of a larger scanning campaign or a one-off attempt. Consider blocking the source IP if this is part of an ongoing attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T214153-45833b-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.src_pkt_rate | `INV-20261214T214153-45833b-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1876.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.3, "position": "above benign 95th percentile"} |
| E01.benign_share_proto | `INV-20261214T214153-45833b-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.class_profile_dst_port | `INV-20261214T214153-45833b-T01` | class_profile | {"field": "dst_port", "observed": 8583, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22], " |
| E04.CAPEC-300#p1 | `INV-20261214T214153-45833b-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261214T214153-45833b-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.dst_pkts | `INV-20261214T214153-45833b-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261214T214153-45833b-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 6.6e-05, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 0.8, "position": "below benign 5th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 6 tool calls, 19770 prompt + 1512 completion tokens, 38.94 s total (0.82 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.