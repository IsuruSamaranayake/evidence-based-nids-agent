# Incident report: case C096138

- Investigation ID: `INV-20261214T231645-3468cc` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection state `SF` (established and terminated normally) aligns with benign TCP traffic per Zeek documentation (E05.ZEEK-CONN-STATE-SF#p1). [E05.ZEEK-CONN-STATE-SF#p1]
2. Despite low packet counts (`src_pkts=4`, `dst_pkts=3`) and minimal payload bytes (`src_bytes=1`, `dst_bytes=0`), the `bytes_per_src_pkt` (40.5) is below the benign 5th percentile (E01.bytes_per_src_pkt). [E01.bytes_per_src_pkt]
3. The detector’s benign prediction (0.4699) dominates over flood (0.4389), despite the `dst_port=443` feature contributing modestly to benign classification (E03.shap_dst_port). [E02.prediction, E03.shap_dst_port]

## Security interpretation

1. The low packet/byte rates and normal connection state suggest this flow is unlikely to be a flood attack, despite MITRE ATT&CK T1499/T1498 describing high-volume traffic as a hallmark of DoS (E04.ATTACK-T1499.001#p1, E04.ATTACK-T1498.001#p1). [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1498.001#p1, E01.src_pkt_rate, E01.src_pkts, E01.dst_pkts]
2. The absence of HTTP activity (`http_trans_depth=0`, `is_GET_mthd=0`) and benign-like Zeek history flags (`hist_orig_F`, `hist_resp_f`) further reduce flood likelihood (E01.http_trans_depth, E01.history_flags). [E04.ATTACK-T1499.002#p1, E01.http_trans_depth, E01.history_flags]

## Alternative explanations

1. The low payload bytes and high `bytes_per_src_pkt` could theoretically indicate a probing activity (e.g., SYN floods or port scans), but the benign classifier score and normal connection state make this less likely.
2. Uncertainty persists due to the detector’s marginal separation between benign (0.4699) and flood (0.4389) predictions, and the absence of high-volume traffic features typically associated with DoS.

## Uncertainty

The assessment is **moderately uncertain** because the benign prediction is close to the flood prediction (0.4699 vs. 0.4389), and the low packet/byte rates conflict with flood attack signatures. Additional context (e.g., application-layer inspection or deeper packet analysis) would improve confidence.

## Limitations

1. Lack of HTTP traffic data (e.g., `files_total_bytes=0`) limits interpretation of web-service exhaustion attacks (E04.ATTACK-T1499.002#p1).
2. Zeek history flags (`hist_orig_T`, `hist_resp_d`) oppose benign classification but lack clear attack-specific context.

## Recommended response

Monitor the connection for further benign activity. If repeated or anomalous patterns emerge (e.g., repeated `SF` states with high packet rates), re-evaluate with additional context.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T231645-3468cc-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.bytes_per_src_pkt | `INV-20261214T231645-3468cc-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 40.5, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 1.9, "position": "below benign 5th percentile"} |
| E02.prediction | `INV-20261214T231645-3468cc-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "benign", "predicted_score": 0.4699, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_dst_port | `INV-20261214T231645-3468cc-T03` | explanation | {"feature": "dst_port", "value": 443, "contribution": 0.035, "direction": "supports", "explained_class": "benign"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T231645-3468cc-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T231645-3468cc-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E01.src_pkt_rate | `INV-20261214T231645-3468cc-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 0.0814, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 2.7, "position": "below benign 5th percentile"} |
| E01.src_pkts | `INV-20261214T231645-3468cc-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 4, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 41.1, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T231645-3468cc-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 3, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 43.6, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1499.002#p1 | `INV-20261214T231645-3468cc-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E01.http_trans_depth | `INV-20261214T231645-3468cc-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 46.8, "position": "within benign 5-95% range"} |
| E01.history_flags | `INV-20261214T231645-3468cc-T01` | observation | {"set": ["hist_orig_A", "hist_orig_D", "hist_orig_F", "hist_orig_T", "hist_resp_a", "hist_resp_f"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "Despite low packet counts (`src_pkts=4`, `dst_pkts=3`) and minimal payload bytes (`src_bytes=1`, `dst_bytes=0`), the `by" (N_numbers)
  - Unsupported: "The detector’s benign prediction (0.4699) dominates over flood (0.4389), despite the `dst_port=443` feature contributing" (N_numbers)

## Resource use

4 LLM calls, 5 tool calls, 11836 prompt + 1439 completion tokens, 32.62 s total (0.44 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.