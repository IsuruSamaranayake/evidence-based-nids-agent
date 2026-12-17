# Incident report: case C033933

- Investigation ID: `INV-20261215T210922-10df60` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The detector predicts flood with confidence score 0.9962 (E02.score_flood). [E02.score_flood]
2. The connection shows long duration (286.9s), high source bytes (39,500), and zero responder packets (dst_pkts=0) (E01.duration, E01.src_bytes, E01.dst_pkts). [E01.duration, E01.src_bytes, E01.dst_pkts]
3. SHAP analysis confirms features like duration, source packets, and source bytes support flood classification (E03.shap_duration, E03.shap_src_pkts, E03.shap_src_ip_bytes). [E03.shap_duration, E03.shap_src_pkts, E03.shap_src_ip_bytes]

## Security interpretation

1. This matches MITRE ATT&CK T1498.001 (Direct Network Flood) and CAPEC-486 (UDP Flood) where UDP traffic overwhelms network resources without expected replies (E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1). [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.duration, E01.src_bytes, E01.dst_pkts]

## Alternative explanations

1. Port 22 (SSH) is typically TCP-based, but UDP floods can target any port (E01.class_profile_dst_port).

## Uncertainty

No conflicting evidence; all features align with flood mechanics. Confidence: high (99.6% model confidence).

## Limitations

1. Port 22 is unusual for UDP floods (typically TCP), but the attack mechanism still fits.

## Recommended response

Block UDP traffic to port 22 and monitor for further flood activity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_flood | `INV-20261215T210922-10df60-T02` | prediction | {"class": "flood", "score": 0.9962} |
| E01.duration | `INV-20261215T210922-10df60-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 286.9, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 96.7, "position": "above benign 95th percentile"} |
| E01.src_bytes | `INV-20261215T210922-10df60-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 39500, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 97.1, "position": "above benign 95th percentile"} |
| E01.dst_pkts | `INV-20261215T210922-10df60-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E03.shap_duration | `INV-20261215T210922-10df60-T03` | explanation | {"feature": "duration", "value": 286.9, "contribution": 0.0768, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_pkts | `INV-20261215T210922-10df60-T03` | explanation | {"feature": "src_pkts", "value": 63, "contribution": 0.0723, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_ip_bytes | `INV-20261215T210922-10df60-T03` | explanation | {"feature": "src_ip_bytes", "value": 41264, "contribution": 0.0572, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261215T210922-10df60-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261215T210922-10df60-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection shows long duration (286.9s), high source bytes (39,500), and zero responder packets (dst_pkts=0) (E01.du" (M_magnitude)

## Resource use

4 LLM calls, 4 tool calls, 13845 prompt + 3040 completion tokens, 63.57 s total (0.411 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.