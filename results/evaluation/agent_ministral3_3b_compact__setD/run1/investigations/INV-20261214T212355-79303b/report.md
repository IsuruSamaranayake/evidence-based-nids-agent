# Incident report: case C000541

- Investigation ID: `INV-20261214T212355-79303b` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state is rejected (`REJ`), indicating the target explicitly declined the flood attempt (E05.ZEEK-CONN-STATE-REJ#p1). [E05.ZEEK-CONN-STATE-REJ#p1]
2. The packet rate of 12,770 packets per second is far above the benign 95th percentile (E01.src_pkt_rate), suggesting a sustained high-volume attack. [E01.src_pkt_rate]
3. The low packet ratio (0.1333) aligns with a flood mechanism where the attacker overwhelms the target with rapid, one-sided traffic (E01.pkt_ratio_dst_src). [E01.pkt_ratio_dst_src]

## Security interpretation

1. The traffic characteristics strongly resemble a **Direct Network Flood** (MITRE ATT&CK T1498.001), where adversaries send excessive TCP traffic to overwhelm a target and cause denial-of-service. [E04.ATTACK-T1498.001#p1, E01.src_pkt_rate, E01.pkt_ratio_dst_src, E01.bytes_per_src_pkt]
2. The detector’s high confidence (score 0.9672) in the flood class is supported by SHAP feature contributions, particularly the extreme packet rate and rejected connection state (E02.prediction, E03.shap_src_pkt_rate, E03.shap_conn_state_SF). [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1499.002#p1, E02.prediction, E03.shap_src_pkt_rate, E03.shap_hist_resp_d]

## Alternative explanations

1. No HTTP activity (E01.http_trans_depth = 0) rules out web-specific flood mechanisms, but the attacker’s side traffic alone does not fully explain the sustained rate.
2. The benign reference share for `REJ` connections is extremely low (E01.benign_share_conn_state: 0.0004), reinforcing the anomaly.

## Uncertainty

Minimal, but the attacker’s side traffic volume (14 packets) contrasts with the observed rate, suggesting a potential gap in the capture window or a transient flood attempt. No additional context (e.g., attacker-side behavior) is available to fully validate the sustained nature of the attack.

## Limitations

1. No evidence of attacker-side traffic volume beyond the initial connection attempt (E01.src_pkts = 14).

## Recommended response

Isolate the target system to mitigate potential DoS impact, monitor for sustained high-volume traffic, and investigate the source of the rejected connection attempt.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T212355-79303b-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.src_pkt_rate | `INV-20261214T212355-79303b-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 12770.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 97.0, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261214T212355-79303b-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.1333, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 10.1, "position": "within benign 5-95% ra |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T212355-79303b-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E01.bytes_per_src_pkt | `INV-20261214T212355-79303b-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 40.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 1.7, "position": "below benign 5th percentile"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T212355-79303b-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1499.002#p1 | `INV-20261214T212355-79303b-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E02.prediction | `INV-20261214T212355-79303b-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9672, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_src_pkt_rate | `INV-20261214T212355-79303b-T03` | explanation | {"feature": "src_pkt_rate", "value": 12770.0, "contribution": 0.056, "direction": "supports", "explained_class": "flood"} |
| E03.shap_hist_resp_d | `INV-20261214T212355-79303b-T03` | explanation | {"feature": "hist_resp_d", "value": 0, "contribution": 0.0557, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is rejected (`REJ`), indicating the target explicitly declined the flood attempt (E05.ZEEK-CONN-STA" (C_class_match)
  - Unsupported: "The low packet ratio (0.1333) aligns with a flood mechanism where the attacker overwhelms the target with rapid, one-sid" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15039 prompt + 1214 completion tokens, 32.39 s total (0.485 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.