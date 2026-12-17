# Output-cap test: v13 (1,024) vs v13b (2,048)

Diagnostic (9 set D cases that hit the cap): complete with v13b = {1: 6}

## Set F

| | accuracy | macro-F1 | benign FPR | abstention | incomplete | unsupported v1/v2 | tokens | latency s | energy Wh |
|---|---|---|---|---|---|---|---|---|---|
| detector | 0.92 | 0.8941 | 0.0769 | 0 | - | - | - | - | - |
| v13 | 0.83 | 0.8548 | 0.0769 | 0.09 | 29/300 | 0.4858/0.6521 | 25712 | 33.57 | 0.5364 |
| v13b | 0.87 | 0.8773 | 0.0769 | 0.05 | 22/300 | 0.4961/0.6688 | 25577 | 34.68 | 0.5798 |

- v13: per run {1: {'n': 100, 'accuracy': 0.82, 'f1_macro': 0.8454, 'fpr_benign': 0.0769, 'abstention': 0.1}, 2: {'n': 100, 'accuracy': 0.82, 'f1_macro': 0.8373, 'fpr_benign': 0.0769, 'abstention': 0.1}, 3: {'n': 100, 'accuracy': 0.83, 'f1_macro': 0.8548, 'fpr_benign': 0.0769, 'abstention': 0.09}}; vs detector {'first_right_second_wrong': 0, 'second_right_first_wrong': 9, 'exact_p': 0.00390625}; incomplete reasons {'assessment rejected after maximum corrections': 29}; complete labels differing from detector 0
- v13b: per run {1: {'n': 100, 'accuracy': 0.89, 'f1_macro': 0.883, 'fpr_benign': 0.0769, 'abstention': 0.03}, 2: {'n': 100, 'accuracy': 0.84, 'f1_macro': 0.8567, 'fpr_benign': 0.0769, 'abstention': 0.08}, 3: {'n': 100, 'accuracy': 0.83, 'f1_macro': 0.8658, 'fpr_benign': 0.0769, 'abstention': 0.11}}; vs detector {'first_right_second_wrong': 0, 'second_right_first_wrong': 5, 'exact_p': 0.0625}; incomplete reasons {'assessment rejected after maximum corrections': 22}; complete labels differing from detector 0
- H_B1_completion: {'complete_only_with_v13b': 16, 'complete_only_with_v13': 9, 'exact_p': 0.2295229434967041}
- H_B2: {'v13b_gap_to_detector': 0.05, 'v13b_minus_v13': 0.04}
- v13b_vs_v13_accuracy: {'first_right_second_wrong': 5, 'second_right_first_wrong': 1, 'exact_p': 0.21875}

## Set E

| | accuracy | macro-F1 | benign FPR | abstention | incomplete | unsupported v1/v2 | tokens | latency s | energy Wh |
|---|---|---|---|---|---|---|---|---|---|
| detector | 0.86 | 0.8268 | 0.2609 | 0 | - | - | - | - | - |
| v13b | 0.85 | 0.8245 | 0.2609 | 0.02 | 10/300 | 0.4735/0.6821 | 25122 | 32.9 | 0.4696 |
| v13 | 0.82 | 0.7962 | 0.2609 | 0.05 | 18/300 | 0.4608/0.6625 | 25489 | 32.76 | 0.4913 |
| v11 | 0.72 | 0.7065 | 0.5652 | 0.07 | 22/300 | 0.376/0.6122 | 22287 | 32.86 | 0.5343 |

- v13b: per run {1: {'n': 100, 'accuracy': 0.83, 'f1_macro': 0.812, 'fpr_benign': 0.2609, 'abstention': 0.04}, 2: {'n': 100, 'accuracy': 0.83, 'f1_macro': 0.812, 'fpr_benign': 0.2609, 'abstention': 0.04}, 3: {'n': 100, 'accuracy': 0.85, 'f1_macro': 0.8245, 'fpr_benign': 0.2609, 'abstention': 0.02}}; vs detector {'first_right_second_wrong': 0, 'second_right_first_wrong': 1, 'exact_p': 1.0}; incomplete reasons {'assessment rejected after maximum corrections': 10}; complete labels differing from detector 0
- v13: per run {1: {'n': 100, 'accuracy': 0.82, 'f1_macro': 0.799, 'fpr_benign': 0.2609, 'abstention': 0.05}, 2: {'n': 100, 'accuracy': 0.8, 'f1_macro': 0.7871, 'fpr_benign': 0.2609, 'abstention': 0.08}, 3: {'n': 100, 'accuracy': 0.82, 'f1_macro': 0.7962, 'fpr_benign': 0.2609, 'abstention': 0.05}}; vs detector {'first_right_second_wrong': 0, 'second_right_first_wrong': 4, 'exact_p': 0.125}; incomplete reasons {'assessment rejected after maximum corrections': 18}; complete labels differing from detector 0
- v11: per run {1: {'n': 100, 'accuracy': 0.67, 'f1_macro': 0.6663, 'fpr_benign': 0.6087, 'abstention': 0.09}, 2: {'n': 100, 'accuracy': 0.71, 'f1_macro': 0.6982, 'fpr_benign': 0.5652, 'abstention': 0.07}, 3: {'n': 100, 'accuracy': 0.74, 'f1_macro': 0.7286, 'fpr_benign': 0.5652, 'abstention': 0.07}}; vs detector {'first_right_second_wrong': 0, 'second_right_first_wrong': 14, 'exact_p': 0.0001220703125}; incomplete reasons {'assessment rejected after maximum corrections': 22}; complete labels differing from detector 38
- H_B1_completion: {'complete_only_with_v13b': 15, 'complete_only_with_v13': 7, 'exact_p': 0.13380050659179688}
- H_B2: {'v13b_gap_to_detector': 0.01, 'v13b_minus_v13': 0.03}
- v13b_vs_v13_accuracy: {'first_right_second_wrong': 4, 'second_right_first_wrong': 1, 'exact_p': 0.375}

