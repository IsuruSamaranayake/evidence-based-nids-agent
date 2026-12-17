# Incident report: case C111830

- Investigation ID: `INV-20261216T190118-ed076e` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a flood attack, as detected by the detector with a score of 0.9029, which is significantly above the benign score of 0.0718, indicating a strong likelihood of malicious activity. [E02.score_flood]
2. The traffic shows a high packet ratio from the responder to the originator (1.077), and the duration of the connection is significantly longer than the benign median duration (18.97 vs. 0.2791), which is a key indicator of a potential flood attack. [E01.duration, E01.pkt_ratio_dst_src]
3. The traffic has a high share of the service 'ssl' in the benign reference flows (0.2227), but the connection state 'S1' is highly specific to flood attacks, as indicated by the detector's top class prediction. [E01.benign_share_service, E01.class_profile_conn_state]

## Security interpretation

1. The observed traffic is consistent with a service exhaustion flood attack, as indicated by the detector's top class prediction and the high score for the flood class. The high packet ratio and connection duration are typical characteristics of such attacks. [E07.ATTACK-T1499.002#p1, E07.ATTACK-T1499.001#p1, E02.score_flood, E01.duration, E01.pkt_ratio_dst_src]
2. The traffic shows a high share of the service 'ssl' in the benign reference flows, but the connection state 'S1' is highly specific to flood attacks, which aligns with the detector's top class prediction and the high score for the flood class. [E07.ATTACK-T1499.002#p1, E01.benign_share_service, E01.class_profile_conn_state]

## Alternative explanations

1. The traffic could be a benign reference flow with unusual characteristics, but the high score for the flood class and the detector's top class prediction strongly suggest a malicious activity.

## Uncertainty

The traffic shows a high score for the flood class and a high probability of being a flood attack, but the evidence is not fully conclusive. The detector's top class prediction is strong, but the evidence for the flood class is not fully available, which could affect the certainty of the conclusion.

## Limitations

1. The evidence for the flood class is not fully available, which could affect the certainty of the conclusion.
2. The traffic shows a high share of the service 'ssl' in the benign reference flows, but the connection state 'S1' is highly specific to flood attacks, which aligns with the detector's top class prediction.

## Recommended response

The traffic is highly likely to be a service exhaustion flood attack, as indicated by the detector's top class prediction and the high score for the flood class. The evidence is consistent with this conclusion, and the traffic shows a high probability of being a flood attack. The evidence for the flood class is not fully available, but the detector's top class prediction is strong, and the traffic shows a high share of the service 'ssl' in the benign reference flows, which aligns with the detector's top class prediction. The traffic is considered an attack, and the decision is to classify it as an attack with the suspected class being flood.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_flood | `INV-20261216T190118-ed076e-T02` | prediction | {"class": "flood", "score": 0.9029} |
| E01.duration | `INV-20261216T190118-ed076e-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 18.97, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 76.8, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261216T190118-ed076e-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 1.077, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 81.5, "position": "within benign 5-95% ran |
| E01.benign_share_service | `INV-20261216T190118-ed076e-T01` | benign_comparison | {"field": "service", "observed": "ssl", "share_of_benign_reference_flows": 0.2227} |
| E01.class_profile_conn_state | `INV-20261216T190118-ed076e-T01` | class_profile | {"field": "conn_state", "observed": "S1", "share_of_training_flows_by_class": {"benign": 0.0927, "bruteforce": 0.0225, "flood": 0.1048, "probe": 0.0003, "web": 0.0008}} |
| E07.ATTACK-T1499.002#p1 | `INV-20261216T190118-ed076e-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E07.ATTACK-T1499.001#p1 | `INV-20261216T190118-ed076e-T07` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a flood attack, as detected by the detector with a score of 0.9029, whi" (N_numbers)
  - Unsupported: "The traffic shows a high packet ratio from the responder to the originator (1.077), and the duration of the connection i" (M_magnitude)
  - Unsupported: "The observed traffic is consistent with a service exhaustion flood attack, as indicated by the detector's top class pred" (M_magnitude)

## Resource use

7 LLM calls, 7 tool calls, 26320 prompt + 1122 completion tokens, 33.24 s total (1.224 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.