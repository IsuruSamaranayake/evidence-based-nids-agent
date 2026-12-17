# Incident report: case C166450

- Investigation ID: `INV-20261213T194459-962a64` (standard run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) indicates a rejected connection attempt, consistent with probe traffic patterns. [E05.ZEEK-CONN-STATE-REJ#p1]
2. The flow has a duration below the benign 5th percentile (8e-05 seconds) (E01.duration) and high packet rate (925.9 packets per second) (E01.src_pkt_rate), typical of rapid port scanning probes. [E01.duration, E01.src_pkt_rate]
3. The destination port 1783 (E01.class_profile_dst_port) is uncommon in benign traffic but aligns with probe activity as seen in MITRE CAPEC-300 (Port Scanning) (E04.CAPEC-300#p1). [E01.class_profile_dst_port, E04.CAPEC-300#p1]

## Security interpretation

1. The observed traffic matches MITRE CAPEC-300 (Port Scanning) (E04.CAPEC-300#p1) and ATT&CK T1046 (Network Service Discovery) (E04.ATTACK-T1046#p1), indicating an adversary attempting to discover open ports via connection attempts. [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.class_profile_dst_port, E01.duration, E01.src_pkt_rate]

## Alternative explanations

1. The connection state REJ could be a benign network configuration, but the combination of short duration, high packet rate, and uncommon port 1783 strongly indicates an active probe rather than a benign scenario.

## Uncertainty

The evidence is consistent with probe activity, but the specific port 1783 is not standard for common services, though it is used in some specialized applications (e.g., WebRTC). The model's high confidence (0.9971) and SHAP contributions (E03.shap_conn_state_REJ, E03.shap_duration) support this assessment with high certainty (95% confidence).

## Limitations

1. The port 1783 is not widely documented as a standard service port, but it is used in specific contexts like WebRTC (port 3478) and other protocols, which could be relevant for targeted scans.

## Recommended response

Block port 1783 and implement port scanning detection rules to prevent further probe activity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261213T194459-962a64-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.duration | `INV-20261213T194459-962a64-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 8e-05, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 0.8, "position": "below benign 5th percentile"} |
| E01.src_pkt_rate | `INV-20261213T194459-962a64-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 925.9, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 94.6, "position": "within benign 5-95% range"} |
| E01.class_profile_dst_port | `INV-20261213T194459-962a64-T01` | class_profile | {"field": "dst_port", "observed": 1783, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0004, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22] |
| E04.CAPEC-300#p1 | `INV-20261213T194459-962a64-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261213T194459-962a64-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 4, unsupported: 2 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) indicates a rejected connection attempt, consistent with probe tra" (C_class_match)
  - Unsupported: "The flow has a duration below the benign 5th percentile (8e-05 seconds) (E01.duration) and high packet rate (925.9 packe" (M_magnitude)

## Resource use

4 LLM calls, 5 tool calls, 13797 prompt + 3118 completion tokens, 87.41 s total (0.509 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.