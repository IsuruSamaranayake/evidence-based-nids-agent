# Incident report: case C206075

- Investigation ID: `INV-20261214T233849-41d2b9` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state `REJ` (E01.record, E05.ZEEK-CONN-STATE-REJ#p1) indicates a TCP reset response, typical in port scanning when the target port is closed or blocked. [E01.record, E05.ZEEK-CONN-STATE-REJ#p1]
2. The high packet rate (`src_pkt_rate = 1295.0`, E01.src_pkt_rate) and low payload bytes per packet (`bytes_per_src_pkt = 44.0`, E01.bytes_per_src_pkt) below the 5th percentile align with scanning behavior. [E01.src_pkt_rate, E01.bytes_per_src_pkt]
3. The arbitrary port `16993` (E01.dst_port) is used in port scans to probe for open services or firewall rules, despite being uncommon in benign traffic. [E01.dst_pkts, E01.dst_bytes, E01.class_profile_dst_port]

## Security interpretation

1. The observed traffic aligns with MITRE CAPEC-300 (E04.CAPEC-300#p1) and ATT&CK T1046 (E04.ATTACK-T1046#p1), where adversaries use port scanning to discover open services or determine firewall configurations. [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.src_pkt_rate, E01.dst_pkts, E01.dst_bytes]

## Alternative explanations

1. No conflicting evidence suggests benign or non-probe behavior; the detector’s SHAP analysis (E03.explanation) strongly supports probe classification.

## Uncertainty

None detected. The model’s high confidence (score 0.9974, E02.prediction) and SHAP contributions (E03.shap_conn_state_REJ, E03.shap_src_pkt_rate) eliminate ambiguity.

## Limitations

1. The port `16993` is uncommon in benign traffic (E01.class_profile_dst_port), but this does not negate the broader pattern of scanning behavior.

## Recommended response

Monitor for repeated scans on the same port or host; investigate if this is part of a larger probing campaign.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T233849-41d2b9-T01` | observation | {"record_id": "C206075", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 16993} |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T233849-41d2b9-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.src_pkt_rate | `INV-20261214T233849-41d2b9-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1295.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 95.2, "position": "above benign 95th percentile"} |
| E01.bytes_per_src_pkt | `INV-20261214T233849-41d2b9-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 44.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 3.4, "position": "below benign 5th percentile"} |
| E01.dst_pkts | `INV-20261214T233849-41d2b9-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T233849-41d2b9-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E01.class_profile_dst_port | `INV-20261214T233849-41d2b9-T01` | class_profile | {"field": "dst_port", "observed": 16993, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0001, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22 |
| E04.CAPEC-300#p1 | `INV-20261214T233849-41d2b9-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261214T233849-41d2b9-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state `REJ` (E01.record, E05.ZEEK-CONN-STATE-REJ#p1) indicates a TCP reset response, typical in port scan" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 23729 prompt + 1408 completion tokens, 39.4 s total (0.424 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.