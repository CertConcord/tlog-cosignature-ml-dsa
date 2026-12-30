"""Read the compatibility declarations for merged vectors."""

import json
from pathlib import Path

INDEX = json.loads((Path(__file__).resolve().parent.parent / 'superseded.json').read_bytes())
ENTRIES = {entry['id']: entry for entry in INDEX['entries']}
COUNTING = {case_id for group in INDEX['options'] if group['option'].get('countMlDsa44') for case_id in group['ids']}


def count_for(case):
    return case['id'] in COUNTING


def present_case(case):
    entry = ENTRIES.get(case['id'])
    return {**{k: v for k, v in case.items() if k not in entry['earlier']}, **entry['now']} if entry else case
