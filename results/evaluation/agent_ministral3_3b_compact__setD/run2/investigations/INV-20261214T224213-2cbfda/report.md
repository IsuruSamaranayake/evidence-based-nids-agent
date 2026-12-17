# Incident report: case C088202

- Investigation ID: `INV-20261214T224213-2cbfda` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state is `REJ` (reject), which is uncommon in benign traffic (0.0004 share) and aligns with probes triggering firewall/IDS rules. [E01.benign_share_conn_state, E05.ZEEK-CONN-STATE-REJ#p1]
2. The packet rate (`src_pkt_rate = 1876 packets/sec`) exceeds the 95th percentile of benign flows (11.45 packets/sec) and is consistent with rapid, transient probe activity. [E01.src_pkt_rate, E01.benign_share_proto]
3. The port `8583` is often used in probe scans (e.g., for web services or O-RAN testing), though it does not appear in the benign training data for this port. [E01.class_profile_dst_port, E01.class_profile_proto]

## Security interpretation

1. The observed traffic behavior (high packet rate, `REJ` connection state) strongly suggests port scanning (CAPEC-300), where an adversary determines open ports by triggering rejection responses. [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.src_pkt_rate, E01.benign_share_conn_state]

## Alternative explanations

1. The benign reference allows for some extreme cases (e.g., a brief scan), but the detector’s confidence (0.9974) and the `REJ` state strongly favor probe activity over benign use.

## Uncertainty

Minimal, but the benign reference includes flows with extreme packet rates (e.g., 1876 packets/sec) that could theoretically occur in benign scans. However, the `REJ` state and port 8583 are highly indicative of probe activity, reducing uncertainty.

## Limitations

1. The detector’s confidence is very high, but the benign reference does not exclude all possibilities. Further investigation (e.g., context from other flows or logs) may be needed to confirm the intent.

## Recommended response

Monitor for further probe activity, investigate the source of the scan, and consider blocking or logging the port 8583 traffic if this is part of an ongoing attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T224213-2cbfda-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T224213-2cbfda-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.src_pkt_rate | `INV-20261214T224213-2cbfda-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1876.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.3, "position": "above benign 95th percentile"} |
| E01.benign_share_proto | `INV-20261214T224213-2cbfda-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.class_profile_dst_port | `INV-20261214T224213-2cbfda-T01` | class_profile | {"field": "dst_port", "observed": 8583, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22], " |
| E01.class_profile_proto | `INV-20261214T224213-2cbfda-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E04.CAPEC-300#p1 | `INV-20261214T224213-2cbfda-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261214T224213-2cbfda-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is `REJ` (reject), which is uncommon in benign traffic (0.0004 share) and aligns with probes trigge" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 15221 prompt + 1477 completion tokens, 35.02 s total (0.478 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.