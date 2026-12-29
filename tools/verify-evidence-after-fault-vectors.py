#!/usr/bin/env python3
"""Independently check vectors/evidence-after-fault.json.

The models of the three functions are those of the verifiers of the earlier vector files.
They derive the outcome of each case without the Node reference. Red controls change one
rule each and must change exactly the listed cases.
"""

import hashlib
import importlib.util
import json
from pathlib import Path

root = Path(__file__).resolve().parent.parent


def load(name):
    spec = importlib.util.spec_from_file_location('verify_' + name.replace('-', '_'), root / f'tools/verify-{name}-vectors.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# Each module loads its own copy of the shared functions.
models = {'checkWitnessState': load('witness-restore'), 'checkLogState': load('tlog-restore'), 'compareWitnessViews': load('witness-views')}
vector = json.loads((root / 'vectors/evidence-after-fault.json').read_bytes())
for path, expected in vector['sourceVectors'].items():
    assert hashlib.sha256((root / path).read_bytes()).hexdigest() == expected, path
short = lambda case: case['id'].removeprefix('evidence-after-fault-')


def derive(case, *rules):
    model = models[case['function']]
    if case['function'] == 'compareWitnessViews':
        outcome, (failed, count) = model.derive(case, **{rule: True for rule in rules}), model.failed_clocks(case)
        # The clock is read once more if all views agree.
        last = outcome['expected'] == 'CONSISTENT' or outcome['expected'] == 'WITNESS_VIEWS_CLOCK' and not failed
        return {**outcome, 'clockReads': count + last}
    return model.derive(case, rules)


assert len(vector['cases']) == len({case['id'] for case in vector['cases']}) == 67
for case in vector['cases']:
    outcome = derive(case)
    assert outcome == case['outcome'], (case['id'], outcome, case['outcome'])
    assert case['expected'] == next(outcome[name] for name in ('expected', 'result', 'code') if name in outcome), case['id']


def changed(function, rule):
    return {short(case) for case in vector['cases'] if case['function'] == function and derive(case, rule) != case['outcome']}


controls = {
    ('checkWitnessState', 'a fault ends the comparison'): {
        'witness-cut-before-the-fork',
        'witness-failed-read-is-not-repeated',
        'witness-fault-between-two-forks',
        'witness-flip-before-the-fork',
        'witness-fork-of-the-record',
        'witness-missing-before-the-fork',
        'witness-the-first-of-two-other-faults',
        'witness-throw-before-the-fork',
        'witness-two-forks-and-one-has-a-fault',
    },
    ('checkWitnessState', 'a fault comes before a conflict'): {
        'witness-cut-before-the-fork',
        'witness-failed-read-is-not-repeated',
        'witness-fault-after-the-fork',
        'witness-fault-between-two-forks',
        'witness-fault-of-the-tree-of-the-record',
        'witness-flip-before-the-fork',
        'witness-fork-of-the-record',
        'witness-missing-before-the-fork',
        'witness-throw-before-the-fork',
        'witness-two-forks-and-one-has-a-fault',
    },
    ('checkWitnessState', 'the last fault is given'): {
        'witness-the-fault-of-the-record-is-last',
        'witness-the-first-of-two-faults',
        'witness-the-first-of-two-other-faults',
    },
    ('checkLogState', 'a fault ends the comparison'): {
        'log-cut-before-the-fork',
        'log-failed-read-is-not-repeated',
        'log-flip-before-the-fork',
        'log-fork-of-the-state',
        'log-missing-before-the-fork',
        'log-the-first-of-two-other-faults',
        'log-the-state-is-the-largest-tree',
        'log-throw-before-the-fork',
    },
    ('checkLogState', 'a fault comes before a conflict'): {
        'log-cut-before-the-fork',
        'log-failed-read-is-not-repeated',
        'log-fault-after-the-fork',
        'log-fault-of-the-tree-of-the-state',
        'log-flip-before-the-fork',
        'log-fork-of-the-state',
        'log-missing-before-the-fork',
        'log-the-state-is-the-largest-tree',
        'log-throw-before-the-fork',
    },
    ('checkLogState', 'the last fault is given'): {
        'log-the-fault-of-the-state-is-last',
        'log-the-first-of-two-faults',
        'log-the-first-of-two-other-faults',
    },
    ('compareWitnessViews', 'clock_first'): {
        'views-fork-and-a-checkpoint-of-another-log',
        'views-fork-and-a-lost-connection',
        'views-fork-and-a-view-that-the-log-did-not-sign',
        'views-fork-and-a-witness-line-that-is-damaged',
        'views-fork-and-an-answer-that-is-no-checkpoint',
        'views-fork-and-another-status',
        'views-fork-and-the-clock-fails-at-a-404',
        'views-fork-and-the-clock-negative',
        'views-fork-and-the-clock-promise',
        'views-fork-and-the-clock-throws',
        'views-fork-at-one-address-of-two-witnesses',
        'views-fork-between-two-views',
        'views-fork-of-another-size',
        'views-fork-of-another-size-and-a-tile-fails',
        'views-fork-with-the-view-after-the-fault',
        'views-fork-with-the-view-before-the-fault',
    },
    ('compareWitnessViews', 'drop_untimed'): {
        'views-fork-and-a-lost-connection',
        'views-fork-and-a-witness-line-that-is-damaged',
        'views-fork-and-another-status',
        'views-fork-and-the-clock-negative',
        'views-fork-and-the-clock-promise',
        'views-fork-and-the-clock-throws',
        'views-fork-at-one-address-of-two-witnesses',
        'views-fork-between-two-views',
        'views-fork-of-another-size',
        'views-fork-of-another-size-and-a-tile-fails',
        'views-no-fork-and-a-tile-fails',
        'views-no-fork-and-the-clock-fails-once',
        'views-no-fork-of-another-size',
    },
}
for (function, rule), names in controls.items():
    assert changed(function, rule) == names, (function, rule, sorted(changed(function, rule) ^ names))
print(f"evidence-after-fault vectors verified: {len(vector['cases'])} cases;",
      '; '.join(f'{function}, {rule}: {len(names)} changed' for (function, rule), names in controls.items()))
