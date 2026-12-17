# Integrity check of the anchored runs

## Hashes (first 16 hex, LF line ends)

- src/agent/harness.py: 83e341a9d49b2948
- src/agent/llm.py: 3f0f8adad0270ea4
- src/agent/tools.py: ff2c47604418139f
- src/agent/validate.py: 5338a67b94d13e41
- src/agent/validate_v2.py: de2e576ad0912b1f
- src/evaluate_agent.py: c0142e30304e15ca
- src/agent/harness_anchored.py: fb6b03b7bfd87403
- src/evaluate_agent_anchored.py: e81e59cfd2bd5f90
- configs/agent_qwen3_1.7b_anchored.json: 40fdc91a8d6e5129
- configs/agent_qwen3_1.7b.json: cb8bbea4b369ebee
- configs/eval_cases_setE_SEALED.json: 9a566f8b9f6a6c56
- src/analyze_anchored.py: 6214566b5c26905b

## agent_qwen3_1.7b_anchored__dev
- counts: {'rows': 6, 'anchor_event': 6, 'anchor_matches_detector': 6, 'high_margin': 4, 'complete_within_allowed': 5}
- incomplete reasons: {'assessment rejected after maximum corrections': 1}
- order_in_pair: {None: 6}; power_plugged: {True: 6}
- problems (0): []

## agent_qwen3_1.7b_anchored__setE
- counts: {'rows': 300, 'anchor_event': 300, 'anchor_matches_detector': 300, 'complete_within_allowed': 282, 'high_margin': 264}
- incomplete reasons: {'assessment rejected after maximum corrections': 18}
- order_in_pair: {1: 150, 2: 150}; power_plugged: {True: 300}
- problems (0): []

## agent_qwen3_1.7b_anchored__setD
- counts: {'rows': 300, 'anchor_event': 300, 'anchor_matches_detector': 300, 'high_margin': 282, 'complete_within_allowed': 281}
- incomplete reasons: {'assessment rejected after maximum corrections': 19}
- order_in_pair: {None: 300}; power_plugged: {True: 300}
- problems (0): []

## agent_qwen3_1.7b__setE
- counts: {'rows': 300}
- incomplete reasons: {'assessment rejected after maximum corrections': 22}
- order_in_pair: {2: 150, 1: 150}; power_plugged: {True: 300}
- problems (0): []
