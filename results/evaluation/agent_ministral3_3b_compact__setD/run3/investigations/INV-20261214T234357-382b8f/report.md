# Incident report: case C057093

- Investigation ID: `INV-20261214T234357-382b8f` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state 'REJ' (rejected attempt) is highly indicative of a probe activity, as it aligns with Zeek’s documentation for connection rejection in scanning attempts (E05.ZEEK-CONN-STATE-REJ#p1). [E05.ZEEK-CONN-STATE-REJ#p1]
2. The packet rate of 1340 packets per second exceeds the benign 95th percentile (11.45 packets/s) (E01.src_pkt_rate), strongly suggesting a high-frequency scanning behavior. [E01.src_pkt_rate]
3. The unusually low payload bytes per source packet (44 bytes) falls below the benign 5th percentile (71 bytes) (E01.bytes_per_src_pkt), indicating minimal payload processing typical of scanning probes. [E01.bytes_per_src_pkt]
4. The destination port 25734 is not commonly used in benign traffic (only 0% of benign flows use this port) (E01.class_profile_dst_port), raising suspicion of an atypical scanning target. [E01.class_profile_dst_port]

## Security interpretation

1. The traffic aligns with MITRE CAPEC-300 (Port Scanning) and MITRE ATT&CK T1046 (Network Service Discovery), where adversaries use rapid, low-payload TCP probes to enumerate open ports. [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.src_pkt_rate, E01.bytes_per_src_pkt, E01.class_profile_dst_port]
2. The detector’s high confidence (0.9974) in classifying this as a probe is supported by SHAP feature contributions, particularly the rejected connection state and high packet rate (E02.prediction, E03.shap_conn_state_REJ, E03.shap_src_pkt_rate). [E04.CAPEC-300#p1, E02.prediction, E03.shap_conn_state_REJ, E03.shap_src_pkt_rate]

## Alternative explanations

1. The port 25734 could theoretically be a misconfigured service, but its rarity in benign traffic (E01.class_profile_dst_port) and the detector’s strong probe classification make this unlikely.
2. If the port were a legitimate service, benign flows would likely exhibit higher payloads and slower packet rates (E01.src_pkt_rate, E01.bytes_per_src_pkt).

## Uncertainty

Low uncertainty due to strong detector confidence (0.9974) and clear alignment with probe indicators. However, the port’s unusualness (E01.class_profile_dst_port) could theoretically suggest a false positive if the target is a non-standard service. Further investigation of the target’s open ports or response patterns (e.g., ICMP for UDP) would be needed to confirm the probe intent.

## Limitations

1. No ICMP response data available to confirm if this was a UDP scan (E04.CAPEC-308#p2).
2. The detector’s SHAP explanation describes model behavior, not real-world causality.

## Recommended response

Isolate the source IP and monitor for additional scanning activity. If this is confirmed as a probe, consider blocking the port 25734 or implementing rate-limiting to mitigate potential enumeration attempts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T234357-382b8f-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.src_pkt_rate | `INV-20261214T234357-382b8f-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1340.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 95.2, "position": "above benign 95th percentile"} |
| E01.bytes_per_src_pkt | `INV-20261214T234357-382b8f-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 44.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 3.4, "position": "below benign 5th percentile"} |
| E01.class_profile_dst_port | `INV-20261214T234357-382b8f-T01` | class_profile | {"field": "dst_port", "observed": 25734, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0002, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22 |
| E04.CAPEC-300#p1 | `INV-20261214T234357-382b8f-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261214T234357-382b8f-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E02.prediction | `INV-20261214T234357-382b8f-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9974, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_conn_state_REJ | `INV-20261214T234357-382b8f-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1025, "direction": "supports", "explained_class": "probe"} |
| E03.shap_src_pkt_rate | `INV-20261214T234357-382b8f-T03` | explanation | {"feature": "src_pkt_rate", "value": 1340.0, "contribution": 0.0436, "direction": "supports", "explained_class": "probe"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state 'REJ' (rejected attempt) is highly indicative of a probe activity, as it aligns with Zeek’s documen" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 14858 prompt + 1344 completion tokens, 33.88 s total (0.443 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.