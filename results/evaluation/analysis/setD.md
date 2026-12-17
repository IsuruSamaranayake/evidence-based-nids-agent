# Set D (typical traffic): results

Plan: notes/part4_setD_plan.md. 100 random test cases (seed 45), 3 runs per model.

## qwen3_1.7b

```
{
 "per_run": [
  {
   "n": 100,
   "accuracy": 0.77,
   "macro_f1": 0.7826,
   "fpr": 0.4211,
   "abstention_rate": 0.11,
   "unsupported_claim_rate": 0.3902,
   "prompt_tokens": 22763.66,
   "completion_tokens": 1521.72,
   "latency_s": 34.2975,
   "energy_kwh": 0.000576,
   "valid_rate": 0.15,
   "incomplete_rate": 0.1
  },
  {
   "n": 100,
   "accuracy": 0.79,
   "macro_f1": 0.8008,
   "fpr": 0.4211,
   "abstention_rate": 0.1,
   "unsupported_claim_rate": 0.3771,
   "prompt_tokens": 22896.76,
   "completion_tokens": 1496.4,
   "latency_s": 33.8985,
   "energy_kwh": 0.000565,
   "valid_rate": 0.15,
   "incomplete_rate": 0.09
  },
  {
   "n": 100,
   "accuracy": 0.78,
   "macro_f1": 0.7793,
   "fpr": 0.4211,
   "abstention_rate": 0.1,
   "unsupported_claim_rate": 0.3824,
   "prompt_tokens": 23082.03,
   "completion_tokens": 1509.75,
   "latency_s": 33.8141,
   "energy_kwh": 0.0005663,
   "valid_rate": 0.16,
   "incomplete_rate": 0.09
  }
 ],
 "missing_cases_runtime_failures": {
  "1": [],
  "2": [],
  "3": []
 },
 "majority": {
  "n": 100,
  "accuracy": 0.79,
  "accuracy_ci95": [
   0.7,
   0.858
  ],
  "macro_f1": 0.8046,
  "fpr": 0.4211,
  "abstention_rate": 0.1,
  "ties_resolved_to_lowest_run": 4,
  "cases_missing_in_some_run": 0
 },
 "detector_on_same_cases": {
  "accuracy": 0.97,
  "accuracy_ci95": [
   0.915,
   0.99
  ],
  "fpr": 0.0526
 },
 "agreement_with_detector": 0.82,
 "mcnemar_agent_vs_detector": {
  "agent_right_detector_wrong": 0,
  "detector_right_agent_wrong": 18,
  "exact_p": 7.6e-06
 },
 "on_detector_errors": {
  "n": 3,
  "corrected": 0,
  "repeated": 3,
  "abstained": 0,
  "cases": [
   [
    "C020686",
    "flood",
    "benign",
    "benign"
   ],
   [
    "C020581",
    "flood",
    "bruteforce",
    "bruteforce"
   ],
   [
    "C093900",
    "benign",
    "flood",
    "flood"
   ]
  ]
 },
 "on_detector_correct": {
  "n": 97,
  "kept": 79,
  "abstained": 10,
  "changed_to_wrong_class": 8
 },
 "agent_wrong_by_true_class": {
  "flood": 3,
  "probe": 1,
  "web": 5,
  "benign": 12
 },
 "agent_labels_on_benign": {
  "flood": 7,
  "benign": 7,
  "abstain": 4,
  "bruteforce": 1
 }
}
```

## ministral3_3b

```
{
 "per_run": [
  {
   "n": 97,
   "accuracy": 0.7526,
   "macro_f1": 0.7474,
   "fpr": 0.0,
   "abstention_rate": 0.1031,
   "unsupported_claim_rate": 0.289,
   "prompt_tokens": 16070.0928,
   "completion_tokens": 1476.8454,
   "latency_s": 35.8257,
   "energy_kwh": 0.0007297,
   "valid_rate": 0.2165,
   "incomplete_rate": 0.0103
  },
  {
   "n": 100,
   "accuracy": 0.83,
   "macro_f1": 0.8527,
   "fpr": 0.0,
   "abstention_rate": 0.09,
   "unsupported_claim_rate": 0.2949,
   "prompt_tokens": 15540.91,
   "completion_tokens": 1378.63,
   "latency_s": 34.5206,
   "energy_kwh": 0.0006934,
   "valid_rate": 0.18,
   "incomplete_rate": 0.0
  },
  {
   "n": 98,
   "accuracy": 0.7857,
   "macro_f1": 0.8033,
   "fpr": 0.0,
   "abstention_rate": 0.0918,
   "unsupported_claim_rate": 0.2905,
   "prompt_tokens": 15528.6327,
   "completion_tokens": 1381.7755,
   "latency_s": 34.5682,
   "energy_kwh": 0.000695,
   "valid_rate": 0.2041,
   "incomplete_rate": 0.0
  }
 ],
 "missing_cases_runtime_failures": {
  "1": [
   "C056431",
   "C087311",
   "C142513"
  ],
  "2": [],
  "3": [
   "C140399",
   "C141509"
  ]
 },
 "majority": {
  "n": 100,
  "accuracy": 0.82,
  "accuracy_ci95": [
   0.733,
   0.883
  ],
  "macro_f1": 0.8145,
  "fpr": 0.0,
  "abstention_rate": 0.07,
  "ties_resolved_to_lowest_run": 1,
  "cases_missing_in_some_run": 5
 },
 "detector_on_same_cases": {
  "accuracy": 0.97,
  "accuracy_ci95": [
   0.915,
   0.99
  ],
  "fpr": 0.0526
 },
 "agreement_with_detector": 0.84,
 "mcnemar_agent_vs_detector": {
  "agent_right_detector_wrong": 0,
  "detector_right_agent_wrong": 15,
  "exact_p": 6.1e-05
 },
 "on_detector_errors": {
  "n": 3,
  "corrected": 0,
  "repeated": 2,
  "abstained": 1,
  "cases": [
   [
    "C020686",
    "flood",
    "benign",
    "benign"
   ],
   [
    "C020581",
    "flood",
    "bruteforce",
    "bruteforce"
   ],
   [
    "C093900",
    "benign",
    "flood",
    "abstain"
   ]
  ]
 },
 "on_detector_correct": {
  "n": 97,
  "kept": 82,
  "abstained": 6,
  "changed_to_wrong_class": 9
 },
 "agent_wrong_by_true_class": {
  "flood": 4,
  "bruteforce": 1,
  "web": 10,
  "benign": 3
 },
 "agent_labels_on_benign": {
  "benign": 16,
  "abstain": 3
 }
}
```

## qwen3_4b

```
{
 "per_run": [
  {
   "n": 100,
   "accuracy": 0.79,
   "macro_f1": 0.8293,
   "fpr": 0.0,
   "abstention_rate": 0.15,
   "unsupported_claim_rate": 0.2736,
   "prompt_tokens": 20808.89,
   "completion_tokens": 3907.0,
   "latency_s": 79.5846,
   "energy_kwh": 0.0015173,
   "valid_rate": 0.36,
   "incomplete_rate": 0.07
  },
  {
   "n": 100,
   "accuracy": 0.77,
   "macro_f1": 0.8784,
   "fpr": 0.0526,
   "abstention_rate": 0.18,
   "unsupported_claim_rate": 0.3123,
   "prompt_tokens": 21086.99,
   "completion_tokens": 3981.39,
   "latency_s": 84.8871,
   "energy_kwh": 0.001548,
   "valid_rate": 0.24,
   "incomplete_rate": 0.13
  },
  {
   "n": 100,
   "accuracy": 0.81,
   "macro_f1": 0.8489,
   "fpr": 0.0,
   "abstention_rate": 0.15,
   "unsupported_claim_rate": 0.2208,
   "prompt_tokens": 20888.95,
   "completion_tokens": 3930.2,
   "latency_s": 66.7774,
   "energy_kwh": 0.0019177,
   "valid_rate": 0.44,
   "incomplete_rate": 0.07
  }
 ],
 "missing_cases_runtime_failures": {
  "1": [],
  "2": [],
  "3": []
 },
 "majority": {
  "n": 100,
  "accuracy": 0.84,
  "accuracy_ci95": [
   0.756,
   0.899
  ],
  "macro_f1": 0.8882,
  "fpr": 0.0,
  "abstention_rate": 0.13,
  "ties_resolved_to_lowest_run": 1,
  "cases_missing_in_some_run": 0
 },
 "detector_on_same_cases": {
  "accuracy": 0.97,
  "accuracy_ci95": [
   0.915,
   0.99
  ],
  "fpr": 0.0526
 },
 "agreement_with_detector": 0.86,
 "mcnemar_agent_vs_detector": {
  "agent_right_detector_wrong": 0,
  "detector_right_agent_wrong": 13,
  "exact_p": 0.0002441
 },
 "on_detector_errors": {
  "n": 3,
  "corrected": 0,
  "repeated": 2,
  "abstained": 1,
  "cases": [
   [
    "C020686",
    "flood",
    "benign",
    "benign"
   ],
   [
    "C020581",
    "flood",
    "bruteforce",
    "bruteforce"
   ],
   [
    "C093900",
    "benign",
    "flood",
    "abstain"
   ]
  ]
 },
 "on_detector_correct": {
  "n": 97,
  "kept": 84,
  "abstained": 12,
  "changed_to_wrong_class": 1
 },
 "agent_wrong_by_true_class": {
  "flood": 9,
  "bruteforce": 1,
  "web": 1,
  "benign": 5
 },
 "agent_labels_on_benign": {
  "benign": 14,
  "abstain": 5
 }
}
```
