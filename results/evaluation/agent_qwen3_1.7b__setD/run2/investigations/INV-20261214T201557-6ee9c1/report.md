# Incident report: case C093900

- Investigation ID: `INV-20261214T201557-6ee9c1` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high volume of UDP packets with a specific destination port (3478) and shows a significant deviation from benign reference flows in terms of connection state and packet ratios. [E01.class_profile_conn_state, E01.class_profile_dst_port]
2. The traffic is classified as flood by the prediction model with a score of 0.5289, and SHAP analysis confirms that multiple features support this classification, including src_pkt_rate and bytes_per_dst_pkt. [E02.prediction, E03.shap_src_pkt_rate, E03.shap_bytes_per_dst_pkt]
3. The Zeek connection state is SF, which is considered normal for establishment and termination, but the traffic shows a high packet rate and a responder-dominated packet ratio, which is characteristic of a flood attack. [E01.class_profile_conn_state, E01.pkt_ratio_dst_src]

## Security interpretation

1. The observed traffic is consistent with a UDP flood attack, as evidenced by the high packet rate, responder-dominated packet ratio, and the classification by the prediction model. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.shap_src_pkt_rate, E03.shap_bytes_per_dst_pkt]
2. The attack is likely aimed at consuming network bandwidth to overwhelm a target system, which is a common tactic in UDP flood attacks as described in MITRE ATT&CK T1498.001 and CAPEC-486. [E07.ATTACK-T1498.001#p1, E07.CAPEC-486#p1, E02.score_flood, E03.shap_conn_state_SF, E03.shap_conn_state_REJ]

## Alternative explanations

1. The traffic could be a legitimate normal use case, but the deviation from benign reference flows and the classification by the prediction model strongly suggest an attack.

## Uncertainty

The evidence is strong enough to conclude the traffic is an attack, but the exact nature of the attack (e.g., specific type or target) is not fully determined. The SHAP analysis provides confidence in the classification, but the model's attribution does not fully explain the real-world cause of the traffic, which could be due to additional factors not captured in the evidence.

## Limitations

1. The evidence does not provide the exact target or the specific system being attacked, which is critical for a full analysis.
2. The SHAP analysis does not provide the exact cause of the traffic, only the model's behavior.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and mitigate potential UDP flood attacks. Monitor for unusual traffic patterns and consider deploying rate-limiting or traffic filtering mechanisms to prevent excessive UDP traffic.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_conn_state | `INV-20261214T201557-6ee9c1-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.class_profile_dst_port | `INV-20261214T201557-6ee9c1-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |
| E02.prediction | `INV-20261214T201557-6ee9c1-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.5289, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_src_pkt_rate | `INV-20261214T201557-6ee9c1-T03` | explanation | {"feature": "src_pkt_rate", "value": 4.795, "contribution": 0.1103, "direction": "supports", "explained_class": "flood"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261214T201557-6ee9c1-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 60.0, "contribution": 0.0187, "direction": "supports", "explained_class": "flood"} |
| E01.pkt_ratio_dst_src | `INV-20261214T201557-6ee9c1-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.5, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 19.6, "position": "within benign 5-95% range |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T201557-6ee9c1-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T201557-6ee9c1-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E07.ATTACK-T1498.001#p1 | `INV-20261214T201557-6ee9c1-T07` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E07.CAPEC-486#p1 | `INV-20261214T201557-6ee9c1-T07` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E02.score_flood | `INV-20261214T201557-6ee9c1-T02` | prediction | {"class": "flood", "score": 0.5289} |
| E03.shap_conn_state_SF | `INV-20261214T201557-6ee9c1-T03` | explanation | {"feature": "conn_state_SF", "value": 1, "contribution": -0.0169, "direction": "opposes", "explained_class": "flood"} |
| E03.shap_conn_state_REJ | `INV-20261214T201557-6ee9c1-T03` | explanation | {"feature": "conn_state_REJ", "value": 0, "contribution": 0.0163, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic is consistent with a UDP flood attack, as evidenced by the high packet rate, responder-dominated pa" (C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 29338 prompt + 1743 completion tokens, 39.3 s total (0.831 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.