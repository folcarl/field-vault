from collections import Counter
from pathlib import Path
import json
from .redaction import redact


def measure():
    truth, matched, extra = Counter(), Counter(), Counter()
    controls = flagged = records = 0
    path = Path(__file__).resolve().parents[1] / 'examples' / 'synthetic.jsonl'
    for row in path.read_text(encoding='utf8').splitlines():
        item = json.loads(row)
        result = redact(item['text'])
        expected = {tuple(x) for x in item['spans']}
        found = {(s.start, s.end, s.kind) for s in result.spans}
        truth.update(x[2] for x in expected)
        matched.update(x[2] for x in expected & found)
        extra.update(x[2] for x in found - expected)
        if not expected:
            controls += 1
            flagged += bool(found)
        records += 1
        if result.restore_local() != item['text']:
            raise ValueError('Round-trip mismatch at ' + item['id'])
        result.clear()
    return {'records': records, 'control_rows': controls, 'flagged_controls': flagged,
            'false_positive_row_rate': flagged / controls,
            'entities': {k: {'support': truth[k], 'recall': matched[k] / truth[k],
                             'extra_spans': extra[k]} for k in sorted(truth)}}


if __name__ == '__main__':
    print(json.dumps(measure(), ensure_ascii=False, indent=2))
