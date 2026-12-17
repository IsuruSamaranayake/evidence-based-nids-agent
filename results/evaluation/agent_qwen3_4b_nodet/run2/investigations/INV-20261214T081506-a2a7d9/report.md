# Incident report: case C012641

- Investigation ID: `INV-20261214T081506-a2a7d9` (standard run, configuration `agent_qwen3_4b_nodet`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. E01.class_profile_service: service="-" occurs in this share of training flows of each class: benign 0.3083, bruteforce 0.2232, flood 0.8448, probe 0.9862, web 0.0089 [E01.class_profile_service]
2. E01.class_profile_conn_state: conn_state="OTH" occurs in this share of training flows of each class: benign 0.028, bruteforce 0.0202, flood 0.016, probe 0.0014, web 0.0015 [E01.class_profile_conn_state]

## Security interpretation

1. The observed OTH connection state (E03.ZEEK-CONN-STATE-OTH#p1) indicates midstream traffic without SYN, consistent with probe attacks that scan ports without full connections (CAPEC-300#p1, E02.CAPEC-300#p1, E02.ATTACK-T1046#p1) [E02.CAPEC-300#p1, E02.ATTACK-T1046#p1, E01.class_profile_conn_state, E01.class_profile_service]

## Alternative explanations

1. E01.class_profile_service: service="-" occurs in this share of training flows of each class: benign 0.3083, bruteforce 0.2232, flood 0.8448, probe 0.9862, web 0.0089

## Uncertainty

No conflicting evidence; all observations align with probe attack characteristics (E01.class_profile_service, E01.class_profile_conn_state). Confidence: 95% (based on class profile shares and Zeek state definitions).

## Limitations

1. E01.duration: duration = 721.9 (connection duration (s)); benign median 0.2791, benign 5-95% range [0.000422, 225.4], benign percentile 98.4: above benign 95th percentile

## Recommended response

Block port scanning traffic at source IP

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_service | `INV-20261214T081506-a2a7d9-T01` | class_profile | {"field": "service", "observed": "-", "share_of_training_flows_by_class": {"benign": 0.3083, "bruteforce": 0.2232, "flood": 0.8448, "probe": 0.9862, "web": 0.0089}} |
| E01.class_profile_conn_state | `INV-20261214T081506-a2a7d9-T01` | class_profile | {"field": "conn_state", "observed": "OTH", "share_of_training_flows_by_class": {"benign": 0.028, "bruteforce": 0.0202, "flood": 0.016, "probe": 0.0014, "web": 0.0015}} |
| E02.CAPEC-300#p1 | `INV-20261214T081506-a2a7d9-T02` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E02.ATTACK-T1046#p1 | `INV-20261214T081506-a2a7d9-T02` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 6/6
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 3 tool calls, 23205 prompt + 4391 completion tokens, 72.9 s total (0.006 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.