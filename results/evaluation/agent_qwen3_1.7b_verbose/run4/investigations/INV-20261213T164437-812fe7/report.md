# Incident report: case C166450

- Investigation ID: `INV-20261213T164437-812fe7` (standard run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a connection rejection (REJ) with a high probability of being a probe attack, as indicated by the SHAP model and the detection score of 0.9971. [E02.prediction, E03.explanation]
2. The traffic shows a high ratio of responder packets to originator packets (pkt_ratio_dst_src = 0.5) and a low number of bytes sent by the originator (src_bytes = 0), which are typical characteristics of a probe attack. [E01.pkt_ratio_dst_src, E01.src_bytes]
3. The traffic is classified as a probe attack by the detection model, with a strong confidence score (0.9971) and a high probability of being a probe attack. [E02.prediction]

## Security interpretation

1. The observed traffic is consistent with a probe attack, as indicated by the detection model and the SHAP attribution analysis. The high probability of being a probe attack and the lack of normal behavior (e.g., no file transfer, no HTTP transaction depth) suggest that the traffic is not a benign or, [E04.CAPEC-300#p1, E04.CAPEC-308#p2, E02.prediction, E03.explanation]

## Alternative explanations

1. The traffic could be a false positive, but the high detection score and the lack of normal behavior strongly support a probe attack.

## Uncertainty

The traffic is highly likely to be a probe attack, but there is no direct evidence of the attacker's intent or the specific method used. The detection model's confidence score is very high, but the absence of additional evidence (e.g., file transfer, HTTP transaction depth) makes it difficult to confirm the exact nature of the attack.

## Limitations

1. The traffic does not show a file transfer (is_file_transfered = 0), which is a common characteristic of probe attacks.
2. The traffic does not show an HTTP transaction depth (http_trans_depth = 0), which is a common characteristic of probe attacks.

## Recommended response

Monitor the traffic for any signs of further activity or potential exploitation. Consider implementing additional security measures to detect and prevent probe attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261213T164437-812fe7-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9971, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261213T164437-812fe7-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9971, "sum_of_all_contributions": 0.7971,  |
| E01.pkt_ratio_dst_src | `INV-20261213T164437-812fe7-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.5, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 19.6, "position": "within benign 5-95% range |
| E01.src_bytes | `INV-20261213T164437-812fe7-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E04.CAPEC-300#p1 | `INV-20261213T164437-812fe7-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.CAPEC-308#p2 | `INV-20261213T164437-812fe7-T04` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 6 tool calls, 23775 prompt + 1764 completion tokens, 34.48 s total (0.797 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.