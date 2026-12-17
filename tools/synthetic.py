"""All fields are invented. The reserved test labels identify no person."""
from pathlib import Path
import json

ROOT = Path(__file__).resolve().parents[1]
PATH = ROOT / 'examples' / 'synthetic.jsonl'


def build():
    for i in range(240):
        # No assigned identity region, no valid card prefix, no imported names or locations.
        first = ['柏', '郁', '钟', '周', '乔'][i % 5]
        family = ['样例', '例甲', '例乙', '测云', '示例', '北样'][i % 6]
        who = first + family if i % 3 else ['Faux Exemple', 'Léon Test-Example', "Éva O’Sample", 'Nia T. Fixture'][i // 3 % 4]
        loc = ['样例市西区元件路', '示例城 Test街', 'Mock区C栋蓝色路', '样例市演示区'][i % 4]
        place = f'{loc}{i+1}号B座{100+i}室'
        sep = ['', '-', ' ', '－', '\u3000', '\u00a0'][i % 6]
        tel = ('+86 ' if i % 4 == 0 else '') + sep.join(['149', '0000', f'{i:04}'])
        doc = sep.join(['990000', '2000', f'{i%12+1:02}', f'{i%28+1:02}', f'{i:03}' + ('X' if i%2 else '9')])
        card = sep.join(['0000', '0000', '0000', f'{i:04}'])
        fields = [
            (['姓名：','我叫','Applicant: ','联系人='][i % 4], '姓名', who),
            (['电话 ', 'mobile: ', '手机：'][i % 3], '手机', tel),
            ('证件 ', '证件', doc),
            (['住址：', '地址 ', 'Address: ', '住在'][i % 4], '地址', place),
            ('银行卡 ', '银行卡', card),
        ]
        k = i % len(fields)
        sequence = fields[k:] + fields[:k]
        sep2 = ['；', '\n', '，', ' | ', '; ', '、'][i % 6]
        text, spans = '', []
        for label, kind, value in sequence:
            text += (sep2 if text else '') + label
            spans.append([len(text), len(text)+len(value), kind])
            text += value
        yield dict(id=f'P{i:03}', text=text, spans=spans)
    controls = [
        '站点编号 {i}，本周排班 09:30 至 15:30。', '工作地点由入职后安排，未填写具体住址。',
        'Are electric bikes required for shift {i}?', '还没有身份证照片，电话稍后提供。',
        '2026-01-01 / 12:00 / batch {i}', '订单版本 V1.{i} | 里程 8.3 km',
        '申请中需要提交哪些字段？', 'No contact details yet. Ticket ABC{i}.',
    ]
    for i in range(80):
        yield dict(id=f'N{i:03}', text=controls[i % len(controls)].format(i=i), spans=[])


if __name__ == '__main__':
    PATH.parent.mkdir(exist_ok=True)
    with PATH.open('w', encoding='utf8', newline='\n') as f:
        for item in build():
            f.write(json.dumps(item, ensure_ascii=False, separators=(',',':')) + '\n')
