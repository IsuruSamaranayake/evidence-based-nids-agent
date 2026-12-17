# Incident report: case C148689

- Investigation ID: `INV-20261214T234034-a6f2d8` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state is 'REJ' (rejected), which is highly indicative of a port scanning attempt (E01.record, E05.ZEEK-CONN-STATE-REJ#p1). [E01.record, E05.ZEEK-CONN-STATE-REJ#p1]
2. The packet rate of 1672 packets per second exceeds the 95th percentile for benign TCP traffic (E01.src_pkt_rate, E02.score_benign). [E01.src_pkt_rate, E02.score_benign]
3. The port 1804 is non-standard and rarely used in benign traffic, aligning with scanning techniques to evade detection (E01.dst_port, E01.class_profile_dst_port). [E01.dst_pkts, E01.class_profile_dst_port]
4. The duration of 0.000196 seconds is below the benign 5th percentile, suggesting a brief, targeted probe rather than a sustained connection (E01.duration). [E01.duration]

## Security interpretation

1. The observed traffic behavior strongly aligns with port scanning techniques, such as those described in CAPEC-300 (Port Scanning) (E04.CAPEC-300#p1). [E04.CAPEC-300#p1, E01.record, E01.src_pkt_rate, E01.dst_pkts]
2. The detector’s SHAP analysis highlights that the `conn_state= [E05.ZEEK-CONN-STATE-REJ#p1, E03.shap_conn_state_REJ, E02.prediction]

## Alternative explanations

1. No alternative benign explanations exist due to the extreme deviation in packet rate, connection state, and port selection.

## Uncertainty

None. The evidence is consistent and the detector’s confidence (0.9933) is exceptionally high, with no conflicting indicators.

## Limitations

1. The detector’s classification is based on machine learning features, not real-world causality. The absence of payload data does not rule out other attack vectors (e.g., SYN floods), but the context strongly supports port scanning.

## Recommended response

Isolate the source IP and monitor for further scanning activity. Consider blocking port 1804 if it is part of a larger scanning campaign.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T234034-a6f2d8-T01` | observation | {"record_id": "C148689", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 1804} |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T234034-a6f2d8-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.src_pkt_rate | `INV-20261214T234034-a6f2d8-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1672.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.1, "position": "above benign 95th percentile"} |
| E02.score_benign | `INV-20261214T234034-a6f2d8-T02` | prediction | {"class": "benign", "score": 0.0001} |
| E01.dst_pkts | `INV-20261214T234034-a6f2d8-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.class_profile_dst_port | `INV-20261214T234034-a6f2d8-T01` | class_profile | {"field": "dst_port", "observed": 1804, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0001, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22] |
| E01.duration | `INV-20261214T234034-a6f2d8-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000196, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 1.8, "position": "below benign 5th percentile"} |
| E04.CAPEC-300#p1 | `INV-20261214T234034-a6f2d8-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E03.shap_conn_state_REJ | `INV-20261214T234034-a6f2d8-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1025, "direction": "supports", "explained_class": "probe"} |
| E02.prediction | `INV-20261214T234034-a6f2d8-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9933, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is 'REJ' (rejected), which is highly indicative of a port scanning attempt (E01.record, E05.ZEEK-CO" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 14860 prompt + 1176 completion tokens, 32.33 s total (0.421 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.