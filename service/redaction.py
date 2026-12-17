"""Context-based redaction for bounded intake messages, all in process."""
from collections import Counter
from dataclasses import dataclass, field
import re

SEPARATOR = r"[ \t\u00a0\u3000－-]?"
PHONE = re.compile(r"(?<!\d)(?:\+?86" + SEPARATOR + r")?1" + SEPARATOR + r"[3-9](?:" + SEPARATOR + r"\d){9}(?!\d)")
ID = re.compile(r"(?<!\d)[1-9](?:" + SEPARATOR + r"\d){5}" + SEPARATOR +
                r"(?:19|20)\d{2}" + SEPARATOR + r"(?:0[1-9]|1[012])" + SEPARATOR +
                r"(?:0[1-9]|[12]\d|3[01])" + SEPARATOR + r"\d{3}[\dXx](?![\dXx])")
CARD = re.compile(r"(?<!\d)\d(?:" + SEPARATOR + r"\d){15,18}(?!\d)")
LABELS = r"电话|手机号?|联系电话|身份证号?|地址|住址|现住|卡号|姓名|phone|address|mobile|card|id number"
STOP = r"(?=[ \t]*(?:[，,。;；\n|、]|$|" + LABELS + r"[:： ]?))"
NAME = re.compile(r"(?:姓名|名字|我叫|申请人|联系人|名叫|\bname|\bapplicant)[ \t]*[:：=]?[ \t]*"
                  r"(?P<value>[\u3400-\u9fff·]{2,12}?|[a-zA-ZÀ-ž'’.-]{1,32}(?:[ \t][a-zA-ZÀ-ž'’.-]{1,32}){1,4}?)" + STOP, re.I)
ADDRESS = re.compile(r"(?:详细地址|地址|住址|现住|住在|\baddress)[ \t]*[:：=]?[ \t]*"
                     r"(?P<value>[^\n，,。;；|、]{4,100}?)" + STOP, re.I)
MARKER = re.compile(r"〔(姓名|手机|证件|银行卡|地址)_\d+〕")
KINDS = (('证件', ID), ('银行卡', CARD), ('手机', PHONE), ('地址', ADDRESS), ('姓名', NAME))


@dataclass(frozen=True)
class Span:
    start: int
    end: int
    kind: str


@dataclass
class Redaction:
    text: str = field(repr=False)
    spans: list[Span] = field(repr=False)
    _local: dict[str, str] = field(repr=False)

    def restore_local(self):
        """Only restore the exact locally produced string. Keep this object in a trusted process."""
        return MARKER.sub(lambda match: self._local[match[0]], self.text)

    def clear(self):
        self._local.clear()


def redact(text: str) -> Redaction:
    if not isinstance(text, str) or len(text) > 16000:
        raise ValueError("Use a single intake message up to 16000 characters")
    if MARKER.search(text):
        raise ValueError("Input already has reserved placeholders")
    spans = []
    for kind, rx in KINDS:
        for candidate in rx.finditer(text):
            start, end = candidate.span('value' if 'value' in rx.groupindex else 0)
            if not any(s.start < end and start < s.end for s in spans):
                spans.append(Span(start, end, kind))
    spans.sort(key=lambda s: s.start)
    cursor, chunks, counters, mapping = 0, [], Counter(), {}
    for span in spans:
        counters[span.kind] += 1
        tag = f"〔{span.kind}_{counters[span.kind]}〕"
        chunks.extend([text[cursor:span.start], tag])
        mapping[tag] = text[span.start:span.end]
        cursor = span.end
    chunks.append(text[cursor:])
    return Redaction(''.join(chunks), spans, mapping)


def mask(kind: str, value: str) -> str:
    if kind == 'name':
        return value[:1] + '**'
    digits = ''.join(ch for ch in value if ch.isdigit())
    if kind == 'phone' and len(digits) >= 11:
        return digits[-11:-8] + '****' + digits[-4:]
    return '***'
