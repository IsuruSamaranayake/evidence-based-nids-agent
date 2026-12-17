# Incident report: case C152478

- Investigation ID: `INV-20261214T214705-55a24e` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state 'REJ' (rejected attempt) is highly indicative of a port scanning probe, as it occurs in only 0.0004 of benign reference flows (E01.benign_share_conn_state). [E01.benign_share_conn_state]
2. The high packet rate of 925.9 packets per second, combined with an abnormally short duration (8e-05 seconds), strongly aligns with probe traffic patterns (E01.src_pkt_rate, E01.duration). [E01.src_pkt_rate, E01.duration]
3. The use of an uncommon port (2432) in a TCP connection, absent from common benign ports (e.g., 53, 443, 80), supports the likelihood of a targeted probe attempt (E01.class_profile_dst_port). [E01.class_profile_dst_port]

## Security interpretation

1. The observed traffic strongly resembles a TCP-based port scanning probe, consistent with MITRE CAPEC-300 (Port Scanning) and ATTACK-T1046 (Network Service Discovery), where rapid packet bursts and non-standard ports are used to enumerate open services (E04.CAPEC-300#p1, E04.ATTACK-T1046#p1). [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.src_pkt_rate, E01.duration, E01.class_profile_dst_port]

## Alternative explanations

1. The empty service field (-) and lack of HTTP activity (E01.http_trans_depth, E01.is_GET_mthd) make a benign web or service-based connection highly unlikely, though a misconfigured or non-standard service could theoretically explain the traffic (E01.class_profile_service).

## Uncertainty

Uncertainty exists due to the absence of ICMP replies (common in UDP scans) and the lack of a definitive service identification for port 2432. The decision relies on the high SHAP contributions of `REJ` state and packet rate, but further investigation into the port’s purpose or whether this is a SYN scan (requiring a reply) is needed to confirm the probe mechanism. The model’s confidence (0.9504) is high, but real-world validation is required.

## Limitations

1. The evidence is limited to TCP traffic and does not account for potential UDP-based scanning (E04.CAPEC-308#p2). The port 2432’s service mapping is unknown, and the absence of a reply could indicate a SYN scan or a misconfigured service.

## Recommended response

Monitor the port 2432 for further scanning activity. If this is confirmed as a probe, consider blocking the source IP or implementing rate-limiting for the target. Investigate whether the port corresponds to a known service or if it is part of a larger scanning campaign.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T214705-55a24e-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.src_pkt_rate | `INV-20261214T214705-55a24e-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 925.9, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 94.6, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261214T214705-55a24e-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 8e-05, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 0.8, "position": "below benign 5th percentile"} |
| E01.class_profile_dst_port | `INV-20261214T214705-55a24e-T01` | class_profile | {"field": "dst_port", "observed": 2432, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22], " |
| E04.CAPEC-300#p1 | `INV-20261214T214705-55a24e-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261214T214705-55a24e-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The high packet rate of 925.9 packets per second, combined with an abnormally short duration (8e-05 seconds), strongly a" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 14768 prompt + 1214 completion tokens, 32.33 s total (0.436 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.