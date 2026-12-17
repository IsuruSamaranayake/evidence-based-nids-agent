# QA-4: validator vs blind human audit

32 claims; human labels {'S': 6, 'P': 9, 'U': 17}.

| View | Agreement | Cohen's kappa | Validator precision (unsupported) | Validator recall (unsupported) | Human unsupported rate | Validator unsupported rate |
|---|---|---|---|---|---|---|
| strict (S only) | 0.41 | -0.06 | 0.77 | 0.38 | 0.81 | 0.41 |
| lenient (S or P) | 0.50 | 0.01 | 0.54 | 0.41 | 0.53 | 0.41 |

Disagreements (lenient view):
- unsupported by the human but passed by the validator: ['Q07', 'Q08', 'Q11', 'Q16', 'Q18', 'Q19', 'Q25', 'Q29', 'Q30', 'Q32']
- flagged by the validator but supported by the human: ['Q01', 'Q02', 'Q04', 'Q10', 'Q21', 'Q24']