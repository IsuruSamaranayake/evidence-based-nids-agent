# Incident report: case C025984

- Investigation ID: `INV-20261214T233641-dce7c7` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state `REJ` (E01.record, E05.ZEEK-CONN-STATE-REJ#p1) indicates a rejected TCP probe attempt, which is atypical for benign traffic (E01.benign_share_conn_state). [E01.record, E05.ZEEK-CONN-STATE-REJ#p1, E01.benign_share_conn_state]
2. The originator sent 1723 packets per second (E01.src_pkt_rate), far exceeding the benign 95th percentile (E01.src_pkt_rate), suggesting a rapid scanning activity. [E01.src_pkt_rate]
3. The connection duration (0.000161 seconds, E01.duration) is below the benign 5th percentile, indicating a very brief, likely automated probe attempt. [E01.duration]

## Security interpretation

1. The observed traffic aligns with MITRE CAPEC-300 (E04.CAPEC-300#p1) and ATT&CK T1046 (E04.ATTACK-T1046#p1), which describe port scanning techniques where rapid, rejected connection attempts are common. [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.src_pkt_rate, E01.record, E01.duration]

## Alternative explanations

1. A potential but less likely explanation is a benign misconfiguration or a very short-lived, non-malicious test connection, but this is inconsistent with the extreme packet rate and rejection state (E01.src_pkt_rate, E01.benign_share_proto, E01.benign_share_conn_state).

## Uncertainty

The port number (1654, E01.dst_port) is uncommon in training data for probe detection, and no UDP activity or ICMP errors were observed (E01.history_flags). However, the strong detector prediction (0.9932, E02.prediction) and SHAP contributions (E03.explanation) strongly support a probe classification. The assessment is **highly confident** in the probe classification but acknowledges the need to verify if the port is actively scanned in a broader network context.

## Limitations

1. No UDP activity or ICMP errors (E01.history_flags), which are often associated with UDP scans (E04.CAPEC-308#p2).
2. Port 1654 is not commonly scanned in training data (E01.class_profile_dst_port).

## Recommended response

Monitor the port 1654 for further suspicious activity, especially if it is part of a larger scanning campaign. Consider blocking or rate-limiting traffic to this port if it is identified as part of an automated probe attempt.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T233641-dce7c7-T01` | observation | {"record_id": "C025984", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 1654} |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T233641-dce7c7-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.benign_share_conn_state | `INV-20261214T233641-dce7c7-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.src_pkt_rate | `INV-20261214T233641-dce7c7-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1723.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E01.duration | `INV-20261214T233641-dce7c7-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000161, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 1.4, "position": "below benign 5th percentile"} |
| E04.CAPEC-300#p1 | `INV-20261214T233641-dce7c7-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261214T233641-dce7c7-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state `REJ` (E01.record, E05.ZEEK-CONN-STATE-REJ#p1) indicates a rejected TCP probe attempt, which is aty" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 14811 prompt + 1218 completion tokens, 32.51 s total (0.44 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.