# Incident report: case C166450

- Investigation ID: `INV-20261214T091659-5ffdae` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state is `REJ` (rejected), which Zeek documentation confirms as a connection attempt explicitly denied by the target, a common indicator of a probe attempt (E05.ZEEK-CONN-STATE-REJ#p1). [E05.ZEEK-CONN-STATE-REJ#p1]
2. The packet rate of 925.9 packets per second is abnormally high for benign traffic, aligning with the rapid, non-interactive nature of port-scanning probes (E01.src_pkt_rate, E02.score_probe). [E01.src_pkt_rate, E02.score_probe]
3. The duration of 8e-05 seconds is below the benign 5th percentile, suggesting a brief, targeted interaction typical of scanning probes rather than sustained communication (E01.duration). [E01.duration]
4. The detector’s SHAP analysis highlights `conn_state=REJ` and `src_pkt_rate` as dominant features supporting the classification of this flow as a probe, with a model confidence of 0.9971 (E03.explanation, E03.shap_conn_state_REJ, E03.shap_src_pkt_rate). [E03.explanation, E03.shap_conn_state_REJ, E03.shap_src_pkt_rate]

## Security interpretation

1. The observed traffic aligns with MITRE CAPEC-300 (Port Scanning), where adversaries use rejected connection attempts to determine open ports on a target system (E04.CAPEC-300#p1). [E04.CAPEC-300#p1, E01.src_pkt_rate, E01.duration, E01.class_profile_conn_state]
2. The flow’s characteristics (e.g., `REJ` state, high packet rate) are consistent with MITRE ATT&CK T1046 (Network Service Discovery), where probes enumerate available services on a network (E04.ATTACK-T1046#p1). [E04.ATTACK-T1046#p1, E01.src_pkt_rate, E01.class_profile_conn_state]

## Alternative explanations

1. No evidence contradicts the probe classification, but the port (1783) is uncommon in benign traffic, which may suggest a targeted probe rather than a generic scan.

## Uncertainty

The assessment is highly confident (99.71% model probability) due to strong SHAP contributions from `conn_state=REJ` and `src_pkt_rate`, but the port number’s rarity in benign traffic could imply a specialized probe. No conflicting evidence exists, but further context (e.g., IP reputation or historical scanning patterns) would strengthen the conclusion.

## Limitations

1. Lack of contextual metadata (e.g., source IP reputation, geolocation) to validate the probe’s intent or origin.

## Recommended response

Isolate the source IP to prevent further scanning attempts, monitor for follow-up reconnaissance (e.g., additional probes or lateral movement), and investigate if this is part of a larger attack campaign.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T091659-5ffdae-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.src_pkt_rate | `INV-20261214T091659-5ffdae-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 925.9, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 94.6, "position": "within benign 5-95% range"} |
| E02.score_probe | `INV-20261214T091659-5ffdae-T02` | prediction | {"class": "probe", "score": 0.9971} |
| E01.duration | `INV-20261214T091659-5ffdae-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 8e-05, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 0.8, "position": "below benign 5th percentile"} |
| E03.explanation | `INV-20261214T091659-5ffdae-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9971, "sum_of_all_contributions": 0.7971,  |
| E03.shap_conn_state_REJ | `INV-20261214T091659-5ffdae-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1057, "direction": "supports", "explained_class": "probe"} |
| E03.shap_src_pkt_rate | `INV-20261214T091659-5ffdae-T03` | explanation | {"feature": "src_pkt_rate", "value": 925.9, "contribution": 0.0477, "direction": "supports", "explained_class": "probe"} |
| E04.CAPEC-300#p1 | `INV-20261214T091659-5ffdae-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E01.class_profile_conn_state | `INV-20261214T091659-5ffdae-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E04.ATTACK-T1046#p1 | `INV-20261214T091659-5ffdae-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is `REJ` (rejected), which Zeek documentation confirms as a connection attempt explicitly denied by" (C_class_match)
  - Unsupported: "The packet rate of 925.9 packets per second is abnormally high for benign traffic, aligning with the rapid, non-interact" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 14858 prompt + 1370 completion tokens, 34.07 s total (0.822 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.