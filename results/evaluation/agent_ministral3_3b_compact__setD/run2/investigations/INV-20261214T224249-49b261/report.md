# Incident report: case C046912

- Investigation ID: `INV-20261214T224249-49b261` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state is `REJ` (rejected attempt), which is highly unusual for benign TCP traffic (only 0.0004 share of benign reference flows, E01.benign_share_conn_state). [E01.benign_share_conn_state]
2. The packet rate of 1499 packets per second exceeds the benign 95th percentile (1182.0 packets/s, E01.src_pkt_rate), indicating an abnormally high activity level. [E01.src_pkt_rate]
3. The destination port (33899) is non-standard and does not align with common benign services (e.g., benign ports include 53, 443, 80, E01.class_profile_dst_port). [E01.class_profile_dst_port]
4. The connection duration (0.000334 seconds) is below the benign 5th percentile (0.000422 seconds, E01.duration), suggesting a rapid, transient interaction. [E01.duration]

## Security interpretation

1. The observed traffic pattern—rapid, rejected TCP packets to an unusual port—is consistent with port scanning techniques (CAPEC-300, ATTACK-T1046), where attackers probe for open services. [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.src_pkt_rate, E01.dst_pkts, E01.src_pkts]
2. The detector’s high confidence (score 0.9974 for probe class, E02.prediction) is supported by SHAP feature contributions, particularly `conn_state=REJ` (contribution 0.102, E03.shap_conn_state_REJ) and `src_pkt_rate` (contribution 0.0443, E03.shap_src_pkt_rate). [E05.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.shap_conn_state_REJ, E03.shap_src_pkt_rate]

## Alternative explanations

1. The `REJ` state could theoretically occur in benign scenarios (e.g., a firewall dropping packets), but the dataset shows this is extremely rare (0.0004 share of benign flows, E01.benign_share_conn_state).
2. The high packet rate and unusual port are more likely to be malicious than benign, given the lack of payload data (src_bytes = 0, E01.src_bytes) and the absence of HTTP activity (E01.http_trans_depth).

## Uncertainty

Minimal, but the decision relies on the detector’s probabilistic classification (Random Forest) and assumes the training data’s benign/attack separation is accurate. No conflicting evidence contradicts the probe classification, but the detector’s SHAP explanation does not confirm the *real-world* cause (e.g., whether the port was intentionally probed or a misconfigured service).

## Limitations

1. No contextual metadata (e.g., IP reputation, user activity) to validate the port scan’s intent beyond the packet-level observations.

## Recommended response

Monitor the target IP for additional scanning activity or escalate for further investigation if this is part of a larger campaign. Consider blocking the port (33899) if it is associated with a known vulnerable service.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T224249-49b261-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.src_pkt_rate | `INV-20261214T224249-49b261-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1499.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 95.4, "position": "above benign 95th percentile"} |
| E01.class_profile_dst_port | `INV-20261214T224249-49b261-T01` | class_profile | {"field": "dst_port", "observed": 33899, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0003, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22 |
| E01.duration | `INV-20261214T224249-49b261-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000334, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 3.3, "position": "below benign 5th percentile"} |
| E04.CAPEC-300#p1 | `INV-20261214T224249-49b261-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261214T224249-49b261-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.dst_pkts | `INV-20261214T224249-49b261-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T224249-49b261-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T224249-49b261-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E02.prediction | `INV-20261214T224249-49b261-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9974, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_conn_state_REJ | `INV-20261214T224249-49b261-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.102, "direction": "supports", "explained_class": "probe"} |
| E03.shap_src_pkt_rate | `INV-20261214T224249-49b261-T03` | explanation | {"feature": "src_pkt_rate", "value": 1499.0, "contribution": 0.0443, "direction": "supports", "explained_class": "probe"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic pattern—rapid, rejected TCP packets to an unusual port—is consistent with port scanning techniques " (M_magnitude)
  - Unsupported: "The detector’s high confidence (score 0.9974 for probe class, E02.prediction) is supported by SHAP feature contributions" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 14862 prompt + 1363 completion tokens, 33.87 s total (0.433 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.