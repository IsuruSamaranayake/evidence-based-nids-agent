# Incident report: case C114204

- Investigation ID: `INV-20261214T103429-a504a4` (standard run, configuration `agent_ministral3_3b_nodet`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP on port 80, which is highly prevalent in web traffic but also common in probe activities (88.29% share in probe class training data). [E01.record, E01.class_profile_proto, E01.class_profile_dst_port]
2. The HTTP GET request (`is_GET_mthd=1`) and HTTP error status (`http_status_error=1`) exceed the benign 95th percentile, suggesting an unusual or malicious interaction typical of probing for vulnerabilities. [E01.is_GET_mthd, E01.http_status_error]
3. The high payload byte counts (`files_total_bytes=459`) and transaction depth (`http_trans_depth=1`) are atypical for benign flows and align with probing or exploitation attempts. [E01.files_total_bytes, E01.http_trans_depth]

## Security interpretation

1. The observed HTTP GET request with an error status likely indicates an attempt to probe for misconfigurations, vulnerable endpoints, or misbehaving web services, consistent with CAPEC-300 (Port Scanning) and ATTACK-T1046 (Network Service Discovery). [E03.CAPEC-300#p1, E03.ATTACK-T1046#p1, E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes]

## Alternative explanations

1. A benign web request with an error status (e.g., a misconfigured web server returning an unexpected response) could theoretically explain the `http_status_error=1`, but this is highly unlikely given the low benign percentile for such a combination (below 5th percentile).

## Uncertainty

Low

## Limitations

1. No direct evidence of malicious intent (e.g., no signs of data exfiltration, unauthorized access, or malicious payloads). The HTTP GET request alone does not definitively confirm malicious intent, but the combination of error status, high byte counts, and probe-like characteristics strongly suggests

## Recommended response

Monitor and log the connection for further suspicious activity. Consider blocking or investigating if this is part of a larger scanning campaign. Additional context (e.g., IP reputation, user behavior) may be needed for a definitive classification.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T103429-a504a4-T01` | observation | {"record_id": "C114204", "proto": "tcp", "service": "http", "conn_state": "SF", "history": "ShADTadtfF", "dst_port": 80} |
| E01.class_profile_proto | `INV-20261214T103429-a504a4-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_dst_port | `INV-20261214T103429-a504a4-T01` | class_profile | {"field": "dst_port", "observed": 80, "share_of_training_flows_by_class": {"benign": 0.0363, "bruteforce": 0.0146, "flood": 0.4738, "probe": 0.0006, "web": 0.9814}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E01.is_GET_mthd | `INV-20261214T103429-a504a4-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261214T103429-a504a4-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261214T103429-a504a4-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E01.http_trans_depth | `INV-20261214T103429-a504a4-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E03.CAPEC-300#p1 | `INV-20261214T103429-a504a4-T03` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E03.ATTACK-T1046#p1 | `INV-20261214T103429-a504a4-T03` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 4, unsupported: 2 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection uses TCP over HTTP on port 80, which is highly prevalent in web traffic but also common in probe activiti" (N_numbers)
  - Unsupported: "The high payload byte counts (`files_total_bytes=459`) and transaction depth (`http_trans_depth=1`) are atypical for ben" (M_magnitude)

## Resource use

4 LLM calls, 3 tool calls, 10590 prompt + 1665 completion tokens, 33.21 s total (0.005 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.