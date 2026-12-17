# Incident report: case C206075

- Investigation ID: `INV-20261214T213943-e5caae` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state `REJ` (rejected attempt) is highly indicative of a probing activity, occurring in only 0.0004 of benign reference flows (E01.benign_share_conn_state). [E01.benign_share_conn_state]
2. The high packet rate of 1295 packets per second exceeds the 95th percentile of benign traffic (95.2%) and is atypical for legitimate communication (E01.src_pkt_rate). [E01.src_pkt_rate]
3. The port 16993 is uncommon in benign traffic and aligns with scanning behavior, as no benign reference flows include this port (E01.class_profile_dst_port). [E01.class_profile_dst_port]

## Security interpretation

1. The observed traffic aligns with MITRE CAPEC-300 (Port Scanning) and MITRE ATT&CK T1046 (Network Service Discovery), where adversaries probe open ports for vulnerability assessment. [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.src_pkt_rate, E01.dst_pkts, E01.bytes_per_src_pkt]
2. The Zeek connection state `REJ` confirms a rejected connection attempt, a key indicator of probing rather than legitimate communication (E05.ZEEK-CONN-STATE-REJ#p1). [E05.ZEEK-CONN-STATE-REJ#p1, E01.record]

## Alternative explanations

1. Flood attacks could also exhibit high packet rates, but they typically involve larger payloads or persistent traffic patterns rather than rapid, small-packet scanning (E01.src_pkt_rate, E01.bytes_per_src_pkt).
2. Bruteforce attempts are less likely without explicit authentication probes or repeated login attempts, which are not observed here (E01.src_pkt_rate, E01.src_bytes).

## Uncertainty

No conflicting evidence exists, but the detector’s classification relies on probabilistic attribution (SHAP contributions) rather than direct causal evidence. The high confidence score (0.9974) suggests strong alignment with probe behavior, but real-world context (e.g., network policies, host responses) could refine interpretation.

## Limitations

1. E01.dst_port=16993 lacks benign reference traffic for direct comparison (E01.class_profile_dst_port).

## Recommended response

Isolate the source IP, monitor for repeated scanning attempts, and investigate potential open ports (16993) for misconfigurations or vulnerabilities.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T213943-e5caae-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.src_pkt_rate | `INV-20261214T213943-e5caae-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1295.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 95.2, "position": "above benign 95th percentile"} |
| E01.class_profile_dst_port | `INV-20261214T213943-e5caae-T01` | class_profile | {"field": "dst_port", "observed": 16993, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0001, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22 |
| E04.CAPEC-300#p1 | `INV-20261214T213943-e5caae-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261214T213943-e5caae-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.dst_pkts | `INV-20261214T213943-e5caae-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.bytes_per_src_pkt | `INV-20261214T213943-e5caae-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 44.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 3.4, "position": "below benign 5th percentile"} |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T213943-e5caae-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.record | `INV-20261214T213943-e5caae-T01` | observation | {"record_id": "C206075", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 16993} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 14798 prompt + 1129 completion tokens, 31.63 s total (0.445 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.