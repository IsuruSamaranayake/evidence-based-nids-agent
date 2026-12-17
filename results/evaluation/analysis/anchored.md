# Detector-anchored agent (v13)

## Set E (runs [1, 2, 3])

| | accuracy | macro-F1 | benign FPR | abstention |
|---|---|---|---|---|
| detector | 0.86 | 0.8268 | 0.2609 | 0.0 |
| anchored | 0.82 | 0.7962 | 0.2609 | 0.05 |
| baseline | 0.72 | 0.7065 | 0.5652 | 0.07 |

- anchored vs detector: {'first_right_second_wrong': 0, 'second_right_first_wrong': 4, 'exact_p': 0.125}
- anchored vs baseline: {'first_right_second_wrong': 12, 'second_right_first_wrong': 2, 'exact_p': 0.012939453125}
- detector right, anchored wrong / detector errors fixed: {'changed': 0, 'abstained': 4, 'detector_errors': 14, 'detector_errors_fixed': 0}
- low-margin cases: {'n': 12, 'detector': {'n': 12, 'accuracy': 0.25, 'f1_macro': 0.1227, 'fpr_benign': 0.6667, 'abstention': 0.0}, 'anchored': {'n': 12, 'accuracy': 0.1667, 'f1_macro': 0.08, 'fpr_benign': 0.6667, 'abstention': 0.1667}}; baseline: {'n': 12, 'accuracy': 0.1667, 'f1_macro': 0.08, 'fpr_benign': 0.6667, 'abstention': 0.1667}
- detector_check: {'investigations': 300, 'conflicting': 210, 'conflicting_on_detector_error': 24, 'detector_error_investigations': 42, 'missing': 18}
- anchored evidence and cost: {'prompt_tokens': 25488.58, 'latency_s': 32.764833, 'energy_kwh': 0.000491, 'investigations': 300, 'unsupported_v1': 0.4608, 'unsupported_v2': 0.6625}
- baseline evidence and cost: {'prompt_tokens': 22287.433333, 'latency_s': 32.8568, 'energy_kwh': 0.000534, 'investigations': 300, 'unsupported_v1': 0.376, 'unsupported_v2': 0.6122}
- per run anchored: {1: {'n': 100, 'accuracy': 0.82, 'f1_macro': 0.799, 'fpr_benign': 0.2609, 'abstention': 0.05}, 2: {'n': 100, 'accuracy': 0.8, 'f1_macro': 0.7871, 'fpr_benign': 0.2609, 'abstention': 0.08}, 3: {'n': 100, 'accuracy': 0.82, 'f1_macro': 0.7962, 'fpr_benign': 0.2609, 'abstention': 0.05}}
- per run baseline: {1: {'n': 100, 'accuracy': 0.67, 'f1_macro': 0.6663, 'fpr_benign': 0.6087, 'abstention': 0.09}, 2: {'n': 100, 'accuracy': 0.71, 'f1_macro': 0.6982, 'fpr_benign': 0.5652, 'abstention': 0.07}, 3: {'n': 100, 'accuracy': 0.74, 'f1_macro': 0.7286, 'fpr_benign': 0.5652, 'abstention': 0.07}}

## Set D (runs [1, 2, 3])

| | accuracy | macro-F1 | benign FPR | abstention |
|---|---|---|---|---|
| detector | 0.97 | 0.9635 | 0.0526 | 0.0 |
| anchored | 0.92 | 0.9379 | 0.0526 | 0.05 |
| earlier_v11_compact_on_D | 0.79 | 0.8046 | 0.4211 | 0.1 |

- anchored vs detector: {'first_right_second_wrong': 0, 'second_right_first_wrong': 5, 'exact_p': 0.0625}
- anchored vs baseline: None
- detector right, anchored wrong / detector errors fixed: {'changed': 0, 'abstained': 5, 'detector_errors': 3, 'detector_errors_fixed': 0}
- low-margin cases: {'n': 6, 'detector': {'n': 6, 'accuracy': 0.8333, 'f1_macro': 0.52, 'fpr_benign': 0.3333, 'abstention': 0.0}, 'anchored': {'n': 6, 'accuracy': 0.6667, 'f1_macro': 0.46, 'fpr_benign': 0.3333, 'abstention': 0.1667}}; baseline: None
- detector_check: {'investigations': 300, 'conflicting': 200, 'conflicting_on_detector_error': 6, 'detector_error_investigations': 9, 'missing': 19}
- anchored evidence and cost: {'prompt_tokens': 24854.673333, 'latency_s': 32.4625, 'energy_kwh': 0.00045, 'investigations': 300, 'unsupported_v1': 0.4459, 'unsupported_v2': 0.6385}
- baseline evidence and cost: None
- per run anchored: {1: {'n': 100, 'accuracy': 0.9, 'f1_macro': 0.9104, 'fpr_benign': 0.0526, 'abstention': 0.07}, 2: {'n': 100, 'accuracy': 0.9, 'f1_macro': 0.9294, 'fpr_benign': 0.0526, 'abstention': 0.07}, 3: {'n': 100, 'accuracy': 0.92, 'f1_macro': 0.9379, 'fpr_benign': 0.0526, 'abstention': 0.05}}
- per run baseline: None

