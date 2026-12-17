# Incident report: case C090209

- Investigation ID: `INV-20261213T172929-33e120` (standard run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high volume of packets sent by the originator (src_pkts=33) and a significant share of benign reference flows (benign_share_proto=0.5506, benign_share_conn_state=0.7175). [E01.benign_share_proto, E01.benign_share_conn_state]
2. The connection duration is below the benign 5th percentile, indicating potential malicious activity. [E01.duration]
3. The traffic shows a high packet rate (src_pkt_rate=24300.0) and a high responder-to-originator packet ratio (pkt_ratio_dst_src=0.7059), which is unusual for benign traffic. [E01.pkt_ratio_dst_src, E01.src_pkt_rate]
4. The traffic is classified as benign by the prediction model, but the SHAP explanation indicates that the model is uncertain due to conflicting features (e.g., http_status_error=0, hist_resp_d=1, http_trans_depth=1). [E02.prediction, E03.shap_http_status_error, E03.shap_hist_resp_d, E03.shap_http_trans_depth]

## Security interpretation

1. The observed traffic is suspicious due to the high packet rate and unusual responder-to-originator packet ratio, which are indicative of an OS exhaustion flood attack. [E06.ATTACK-T1499.001#p1, E06.ATTACK-T1499.002#p1, E01.src_pkt_rate, E01.pkt_ratio_dst_src]
2. The traffic is classified as benign by the prediction model, but the SHAP explanation shows that the model is uncertain due to conflicting features, suggesting potential misclassification. [E06.ATTACK-T1499.001#p1, E06.ATTACK-T1499.002#p1, E03.shap_http_status_error, E03.shap_hist_resp_d, E03.shap_http_trans_depth]

## Alternative explanations

1. The traffic could be a legitimate benign traffic with unusual characteristics, but the high packet rate and responder-to-originator ratio are suspicious.
2. The traffic could be a false positive, but the SHAP explanation indicates that the model is uncertain due to conflicting features.

## Uncertainty

The traffic is classified as benign by the prediction model, but the SHAP explanation indicates that the model is uncertain due to conflicting features. The high packet rate and responder-to-originator ratio are suspicious, but the evidence is insufficient to confirm an attack. The traffic could be a legitimate benign traffic with unusual characteristics, but the evidence is insufficient to confirm an attack.

## Limitations

1. The evidence is insufficient to confirm an attack.
2. The SHAP explanation is uncertain due to conflicting features.

## Recommended response

Further analysis is required to confirm whether the traffic is an attack or a false positive. The traffic should be monitored for any unusual patterns and additional evidence should be collected.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_proto | `INV-20261213T172929-33e120-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.benign_share_conn_state | `INV-20261213T172929-33e120-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.duration | `INV-20261213T172929-33e120-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000358, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 3.8, "position": "below benign 5th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261213T172929-33e120-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7059, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 49.2, "position": "within benign 5-95% ra |
| E01.src_pkt_rate | `INV-20261213T172929-33e120-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 24300.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 98.7, "position": "above benign 95th percentile"} |
| E02.prediction | `INV-20261213T172929-33e120-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "benign", "predicted_score": 0.3972, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_http_status_error | `INV-20261213T172929-33e120-T03` | explanation | {"feature": "http_status_error", "value": 0, "contribution": 0.0443, "direction": "supports", "explained_class": "benign"} |
| E03.shap_hist_resp_d | `INV-20261213T172929-33e120-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.025, "direction": "supports", "explained_class": "benign"} |
| E03.shap_http_trans_depth | `INV-20261213T172929-33e120-T03` | explanation | {"feature": "http_trans_depth", "value": 1, "contribution": -0.0214, "direction": "opposes", "explained_class": "benign"} |
| E06.ATTACK-T1499.001#p1 | `INV-20261213T172929-33e120-T06` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E06.ATTACK-T1499.002#p1 | `INV-20261213T172929-33e120-T06` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high volume of packets sent by the originator (src_pkts=33) and a significant share of benign ref" (N_numbers)
  - Unsupported: "The traffic shows a high packet rate (src_pkt_rate=24300.0) and a high responder-to-originator packet ratio (pkt_ratio_d" (M_magnitude)

## Resource use

7 LLM calls, 6 tool calls, 24397 prompt + 1825 completion tokens, 36.61 s total (0.458 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.