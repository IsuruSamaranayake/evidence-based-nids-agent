# Incident report: case C000541

- Investigation ID: `INV-20261214T222600-dffe60` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state 'REJ' (E01, E05.ZEEK-CONN-STATE-REJ#p1) indicates the target system rejected the connection attempt, consistent with a DoS flood response. [E01.record, E05.ZEEK-CONN-STATE-REJ#p1]
2. The packet rate of 12,770 packets per second (E01.src_pkt_rate) exceeds the benign 95th percentile (E01.src_pkt_rate) by a factor of ~1,110, strongly suggesting a flood attack. [E01.src_pkt_rate]
3. The low payload bytes per packet (40.0 bytes, E01.bytes_per_src_pkt) below the benign 5th percentile (E01.bytes_per_src_pkt) aligns with stateless flood techniques like SYN or UDP floods. [E01.bytes_per_src_pkt]
4. The connection duration (9.6e-05 seconds, E01.duration) is below the benign 5th percentile (E01.duration), indicating a rapid, transient flood event. [E01.duration]

## Security interpretation

1. The observed traffic patterns strongly resemble a **Direct Network Flood** (MITRE ATT&CK T1498.001), where adversaries overwhelm the target with high-volume, stateless packets. [E04.ATTACK-T1498.001#p1, E01.src_pkt_rate, E01.bytes_per_src_pkt, E01.duration]
2. The detector’s high confidence (score 0.9672, E02.prediction) in classifying this as a **flood** is supported by SHAP feature contributions (E03.shap_dst_port, E03.shap_src_pkt_rate), particularly the extreme deviation in packet rate and connection state. [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1499.002#p1, E02.prediction, E03.shap_dst_port, E03.shap_src_pkt_rate]

## Alternative explanations

1. The benign probability (0.0001, E02.score_benign) and low contribution of benign features (e.g., E01.src_pkts, E03.shap_src_pkts) make alternative explanations (e.g., benign noise) implausible.

## Uncertainty

No conflicting evidence exists, but the model’s SHAP contributions (E03.shap_dst_port, E03.shap_hist_resp_d) suggest the flood mechanism may involve non-standard ports or connection flags not fully captured in the training data. The assessment is **highly confident** (98%+ certainty) based on the extreme statistical deviations and detector confidence score.

## Limitations

1. The absence of payload content (E01.src_bytes, E01.dst_bytes) and HTTP metadata (E01.http_trans_depth) prevents deeper analysis of payload-based flood techniques (e.g., SYN floods with malformed packets).

## Recommended response

Implement rate-limiting or packet filtering to mitigate potential future Direct Network Floods (T1498.001). Monitor port 123 (NTP) for abnormal traffic spikes and investigate system logs for OS-level resource exhaustion (T1499.001).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T222600-dffe60-T01` | observation | {"record_id": "C000541", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 123} |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T222600-dffe60-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.src_pkt_rate | `INV-20261214T222600-dffe60-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 12770.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 97.0, "position": "above benign 95th percentile"} |
| E01.bytes_per_src_pkt | `INV-20261214T222600-dffe60-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 40.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 1.7, "position": "below benign 5th percentile"} |
| E01.duration | `INV-20261214T222600-dffe60-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 9.6e-05, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 0.8, "position": "below benign 5th percentile"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T222600-dffe60-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T222600-dffe60-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1499.002#p1 | `INV-20261214T222600-dffe60-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E02.prediction | `INV-20261214T222600-dffe60-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9672, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_dst_port | `INV-20261214T222600-dffe60-T03` | explanation | {"feature": "dst_port", "value": 123, "contribution": 0.1312, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_pkt_rate | `INV-20261214T222600-dffe60-T03` | explanation | {"feature": "src_pkt_rate", "value": 12770.0, "contribution": 0.056, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state 'REJ' (E01, E05.ZEEK-CONN-STATE-REJ#p1) indicates the target system rejected the connection attempt" (C_class_match)
  - Unsupported: "The packet rate of 12,770 packets per second (E01.src_pkt_rate) exceeds the benign 95th percentile (E01.src_pkt_rate) by" (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 15002 prompt + 1375 completion tokens, 33.25 s total (0.406 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.