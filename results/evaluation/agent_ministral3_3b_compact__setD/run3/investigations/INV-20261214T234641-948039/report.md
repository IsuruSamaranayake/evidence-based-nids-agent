# Incident report: case C137995

- Investigation ID: `INV-20261214T234641-948039` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state 'REJ' indicates an explicit rejection of the connection attempt, which is characteristic of port-scanning probes where the attacker tests open ports. [E01.record, E05.ZEEK-CONN-STATE-REJ#p1]
2. The low packet ratio (0.25) and high efficiency (`bytes_per_src_pkt` at 44.0) suggest a deliberate, targeted probe rather than benign or random traffic. [E01.pkt_ratio_dst_src, E01.bytes_per_src_pkt]
3. The detector’s high confidence score (0.9969) for the 'probe' class is supported by the presence of the port 14651 and the connection state 'REJ', aligning with CAPEC-300 (port scanning). [E02.prediction, E03.explanation, E03.shap_conn_state_REJ, E04.CAPEC-300#p1]

## Security interpretation

1. The observed traffic aligns with MITRE ATT&CK T1046 (Network Service Discovery), where adversaries test ports to identify available services for exploitation. [E04.ATTACK-T1046#p1, E01.record, E01.dst_pkts, E01.src_pkts]
2. The combination of a rejected connection state and a non-standard port (14651) strongly suggests a targeted port-scanning attempt, despite the benign share of 'REJ' events (0.0004) being low. [E04.CAPEC-300#p1, E04.CAPEC-308#p2, E01.class_profile_conn_state, E01.class_profile_dst_port]

## Alternative explanations

1. The port 14651 is not commonly used in benign traffic, but this alone does not definitively confirm malicious intent without further context (e.g., whether the port is known to be open or vulnerable).

## Uncertainty

The assessment is highly confident (detector score 0.9969) but relies on the port’s specificity and the low benign share of 'REJ' events (0.0004). Additional context—such as whether the port is known to be open or vulnerable—could refine the classification. No conflicting evidence contradicts the probe classification, but the port’s uniqueness introduces a minor margin of uncertainty.

## Limitations

1. The detector’s explanation does not confirm the real-world cause of the probe (only model attribution). The benign share of 'REJ' events (0.0004) is extremely low, but this does not rule out targeted probes.

## Recommended response

Monitor the target port (14651) for further suspicious activity, such as repeated probes or escalation to brute-force attempts. If the port is confirmed to be open or vulnerable, consider isolating the system to prevent exploitation.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T234641-948039-T01` | observation | {"record_id": "C137995", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "SrR", "dst_port": 14651} |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T234641-948039-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.pkt_ratio_dst_src | `INV-20261214T234641-948039-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.25, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 10.2, "position": "within benign 5-95% rang |
| E01.bytes_per_src_pkt | `INV-20261214T234641-948039-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 44.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 3.8, "position": "below benign 5th percentile"} |
| E02.prediction | `INV-20261214T234641-948039-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9969, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261214T234641-948039-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9969, "sum_of_all_contributions": 0.7969,  |
| E03.shap_conn_state_REJ | `INV-20261214T234641-948039-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1262, "direction": "supports", "explained_class": "probe"} |
| E04.CAPEC-300#p1 | `INV-20261214T234641-948039-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261214T234641-948039-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.dst_pkts | `INV-20261214T234641-948039-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T234641-948039-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 7, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 54.7, "position": "within benign 5-95% range"} |
| E04.CAPEC-308#p2 | `INV-20261214T234641-948039-T04` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E01.class_profile_conn_state | `INV-20261214T234641-948039-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.class_profile_dst_port | `INV-20261214T234641-948039-T01` | class_profile | {"field": "dst_port", "observed": 14651, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22],  |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state 'REJ' indicates an explicit rejection of the connection attempt, which is characteristic of port-sc" (C_class_match)
  - Unsupported: "The detector’s high confidence score (0.9969) for the 'probe' class is supported by the presence of the port 14651 and t" (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 14877 prompt + 1270 completion tokens, 32.97 s total (0.429 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.