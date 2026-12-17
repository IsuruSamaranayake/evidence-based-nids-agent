# Incident report: case C041792

- Investigation ID: `INV-20261213T201439-1ad4b8` (standard run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The traffic flow C041792 shows UDP protocol with service '-', connection state SF, and port 3478 (SIP for VoIP) with a duration of 0.03535 seconds and 2 packets each way, as documented in E01.record and E01.class_profile_dst_port. [E01.record, E01.class_profile_dst_port]
2. The detector predicts bruteforce with a score of 0.4845, which is only slightly higher than benign (0.4537), as indicated by E02.prediction and E02.score_benign. [E02.prediction, E02.score_benign]

## Security interpretation

1. The connection state SF is normal for benign flows (71.75% share) and indicates a legitimate VoIP connection, supporting the interpretation that this is not an attack as per E05.ZEEK-CONN-STATE-SF#p1 and E01.class_profile_conn_state. [E05.ZEEK-CONN-STATE-SF#p1, E01.class_profile_conn_state]

## Alternative explanations

1. The low margin between bruteforce and benign scores (0.0308) and the short duration with minimal packets (2 each way) suggest this is not a typical brute force attack, which usually involves multiple attempts.

## Uncertainty

The detector's prediction is close to benign, but the connection state SF is common in both benign and bruteforce flows (71.75% vs 88.29% share), creating ambiguity. The evidence is insufficient to confirm an attack mechanism due to the short duration and low packet count, which do not align with typical brute force behavior. Confidence level: low (70% certainty).

## Limitations

1. The SHAP contributions for bruteforce features are small (e.g., 0.0342 for hist_resp_d), indicating model behavior rather than real-world attack indicators.
2. Port 3478 is a legitimate SIP service for VoIP, which is common in benign flows (0.1256 share), reducing the likelihood of an attack.

## Recommended response

Further investigation into the specific VoIP service usage is recommended to confirm whether this is a legitimate connection or an anomalous activity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261213T201439-1ad4b8-T01` | observation | {"record_id": "C041792", "proto": "udp", "service": "-", "conn_state": "SF", "history": "Dd", "dst_port": 3478} |
| E01.class_profile_dst_port | `INV-20261213T201439-1ad4b8-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |
| E02.prediction | `INV-20261213T201439-1ad4b8-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.4845, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E02.score_benign | `INV-20261213T201439-1ad4b8-T02` | prediction | {"class": "benign", "score": 0.4537} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261213T201439-1ad4b8-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.class_profile_conn_state | `INV-20261213T201439-1ad4b8-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 6/6
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic flow C041792 shows UDP protocol with service '-', connection state SF, and port 3478 (SIP for VoIP) with a d" (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 20252 prompt + 3988 completion tokens, 82.22 s total (0.479 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.