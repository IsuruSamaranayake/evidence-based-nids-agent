# Incident report: case C206075

- Investigation ID: `INV-20261214T224001-930464` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state `REJ` (E01.record, E05.ZEEK-CONN-STATE-REJ#p1) indicates a rejected connection attempt, typical in TCP-based port scanning probes. [E01.record, E05.ZEEK-CONN-STATE-REJ#p1]
2. The packet rate (`src_pkt_rate = 1295 packets/sec`, E01.src_pkt_rate) exceeds the benign 95th percentile (E01.src_pkt_rate), suggesting rapid, automated probing behavior. [E01.src_pkt_rate]
3. The port `16993` (E01.dst_port) is non-standard and aligns with probe attempts targeting uncommon ports (E01.class_profile_dst_port). [E01.dst_pkts, E01.class_profile_dst_port]

## Security interpretation

1. The traffic pattern strongly resembles **Network Service Discovery** (ATTACK-T1046#p1) and **Port Scanning** (CAPEC-300#p1), where adversaries probe open ports to identify targets. [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.src_pkt_rate, E01.dst_pkts, E01.dst_pkts]
2. The detector’s SHAP analysis (E03.explanation) highlights `conn_state=REJ` and `src_pkt_rate` as dominant features, reinforcing probe classification. [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E03.shap_conn_state_REJ, E03.shap_src_pkt_rate]

## Alternative explanations

1. No evidence contradicts the probe classification, but the port `16993` could theoretically be benign if a custom service exists (E01.class_profile_dst_port).

## Uncertainty

Low uncertainty due to strong detector prediction (0.9974) and clear SHAP contributions. However, reliance on a single port (16993) introduces minor ambiguity if it is non-standard but legitimate.

## Limitations

1. The detector’s classification is based on model attribution (SHAP), not real-world causality. No additional context (e.g., attacker intent or target system) is available.

## Recommended response

Monitor the target port `16993` for repeated probing attempts. Investigate if this is part of a broader scanning campaign (e.g., via network segmentation or SIEM alerts).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T224001-930464-T01` | observation | {"record_id": "C206075", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 16993} |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T224001-930464-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.src_pkt_rate | `INV-20261214T224001-930464-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1295.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 95.2, "position": "above benign 95th percentile"} |
| E01.dst_pkts | `INV-20261214T224001-930464-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.class_profile_dst_port | `INV-20261214T224001-930464-T01` | class_profile | {"field": "dst_port", "observed": 16993, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0001, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22 |
| E04.CAPEC-300#p1 | `INV-20261214T224001-930464-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261214T224001-930464-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E03.shap_conn_state_REJ | `INV-20261214T224001-930464-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1022, "direction": "supports", "explained_class": "probe"} |
| E03.shap_src_pkt_rate | `INV-20261214T224001-930464-T03` | explanation | {"feature": "src_pkt_rate", "value": 1295.0, "contribution": 0.0435, "direction": "supports", "explained_class": "probe"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state `REJ` (E01.record, E05.ZEEK-CONN-STATE-REJ#p1) indicates a rejected connection attempt, typical in " (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 15026 prompt + 1324 completion tokens, 33.58 s total (0.421 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.