import csv
import re
import sys
from functools import lru_cache

import regex

WILDCARD = "<*>"
TIMEOUT = 0.02
TYPES = {
    "path": (r'/[^\s"]+', "/tmp/example.dat"),
    "account": (r"[\w.@+-]+", "other_user"),
    "attribute": (r"[\w.@+-]*", "peer17"),
    "actor": (r"(?:\((?:[ug]id|user)=[^() ]+\)|[\w.-]+(?:\([^()]*\))?)", "guest(uid=931)"),
    "endpoint": (r"[\w.-]+:\d+", "other.host:4055"),
    "quantity": (r"[\d.]+ *[KMGT]?i?B", "17 KiB"),
    "id": (r"[a-zA-Z][\w-]*[_-]-?\d{4,}[\w.-]*", "obj_891234"),
    "interface": (r"(?:en|eth|wlan|wl|lo|utun)\d+", "eth17"),
    "hostname": (r"[\w.-]*", "peer.example"),
    "bracket": (r"[^\[\]\r\n]+", "peer-46"),
    "qualified": (r"[\w$]+(?:\.[\w$]+){2,}", "org.test.event"),
    "number": (r"[+-]?\d+", "7319"),
    "identifier": (r"[\w.-]+", "task_7164"),
    "tail": (r".*", "timeout"),
}
TAG = re.compile(r"\{#([a-z]+)#\}|<\*>")


def token(k):
    return "{#" + k + "#}"


@lru_cache(maxsize=8192)
def plan(old):
    if not old or "{#" in old or len(old) > 1000:
        return old, ()
    t = old
    t = re.sub(r'(?<=\s)/[^\s"()\[\],;]+(?=\s|$)', token("path"), t)
    t = re.sub(r"(?<!\S)[a-zA-Z]+_-?<\*>(?=\s|$)", token("id"), t)
    t = re.sub(r"^(?:en|eth|wlan|wl|lo|utun)\d+(?=: )", token("interface"), t)
    t = re.sub(
        r"(\b(?:user|uid|euid|ruser|rhost|tty|logname)=)[\w.@+-]+(?=\s|$)",
        lambda m: m[1] + token("attribute"),
        t,
        flags=re.I,
    )
    t = re.sub(
        r"((?:\bpassword for|\binvalid user|\bfor user|; user) )[\w.@+-]+(?= from | by | \[|$)",
        lambda m: m[1] + token("account"),
        t,
        flags=re.I,
    )
    t = re.sub(r"(?<= by )\(<\*>\)$", token("actor"), t)
    t = re.sub(r"(?<= from <\*> )\(\)(?= )", "(" + token("hostname") + ")", t)
    t = re.sub(
        r"(\b(?:action|package|packageName)\s*[:=]\s*)(?:[\w$]+\.){2,}<\*>",
        lambda m: m[1] + token("qualified"),
        t,
    )
    if re.search(r"\bsize[: ]", t, re.I) and re.search(r"\bfree[: ]", t, re.I):
        t = re.sub(r"(\bon )[\w.-]+-<\*>(?= )", lambda m: m[1] + token("endpoint"), t)
        t = re.sub(
            r"(\bsize:? )<\*>(?: (?:[KMGT]?i?B|<\*>))? *,? (free:? )<\*>(?: (?:[KMGT]?i?B|<\*>))?(?=[)]|$)",
            lambda m: m[1] + token("quantity") + ", " + m[2] + token("quantity"),
            t,
        )
    t = re.sub(r"\[<\*>(?= [A-Za-z])", "[" + token("bracket") + "]", t)
    t = re.sub(r"(\bfrom )<\*>(?= [a-z]+[A-Z]\w* )", lambda m: m[1] + token("identifier") + ".", t)
    if re.search(r"\bid\b", t, re.I) and t.count(" =") >= 2:
        t = re.sub(
            r"(\bid(?: =)? )<\*>(?= (?:\w+ )?\w+ =)",
            lambda m: m[1] + token("number") + ",",
            t,
            flags=re.I,
        )
        if t.endswith(" =") and "{#number#}" in t:
            t += token("tail")
    new = TAG.sub(WILDCARD, t)
    if old == new or len(re.findall("[A-Za-z]+", new)) < 1:
        return old, ()
    return new, tuple(m[1] for m in TAG.finditer(t))


@lru_cache(maxsize=4096)
def pattern(template):
    return regex.compile("(.*?)".join(map(regex.escape, template.split(WILDCARD))))


def fits(template, message):
    try:
        return pattern(template).fullmatch(message, timeout=TIMEOUT) is not None
    except TimeoutError:
        return False


def valid_slot(rx, message, match, index, kind):
    value = match[index]
    spec, alternate = TYPES[kind]
    if not re.fullmatch(spec, value):
        return False
    if value == alternate:
        alternatives = (
            "peer",
            "/var/x",
            "node:55",
            "22 MB",
            "a.b.c",
            "(uid=91)",
            "ref_1234",
            "-5",
            "en3",
        )
        alternate = next((a for a in alternatives if a != value and re.fullmatch(spec, a)), None)
    if not alternate:
        return False
    start, end = match.span(index)
    changed = message[:start] + alternate + message[end:]
    check = rx.fullmatch(changed, timeout=TIMEOUT)
    return bool(
        check and check[index] == alternate and check.span(index) == (start, start + len(alternate))
    )


def preserves_literals(old, new, message, match):
    for i, literal in enumerate(new.split(WILDCARD)):
        words = list(re.finditer("[a-zA-Z]{2,}", literal))
        if not words:
            continue
        offset = match.end(i) if i else 0
        for index in {words[0].start(), words[-1].start()}:
            pos = offset + index
            changed = message[:pos] + "§" + message[pos + 1 :]
            if not fits(old, changed) and fits(new, changed):
                return False
    return True


def repair(template, samples, history=()):
    candidate, types = plan(template)
    if candidate == template or not any(types):
        return template
    samples = tuple(dict.fromkeys(samples))
    if not samples or not all(fits(candidate, x) for x in samples):
        return template
    before, after = pattern(template), pattern(candidate)
    try:
        for x in dict.fromkeys(history):
            previous = before.fullmatch(x, timeout=TIMEOUT)
            current = after.fullmatch(x, timeout=TIMEOUT)
            if previous and not current:
                return template
        for message in samples:
            match = after.fullmatch(message, timeout=TIMEOUT)
            if not match:
                return template
            for i, kind in enumerate(types, 1):
                if kind and not valid_slot(after, message, match, i, kind):
                    return template
            if not preserves_literals(template, candidate, message, match):
                return template
    except TimeoutError:
        return template
    return candidate


def repair_batch(templates, messages, history=()):
    templates = list(templates)
    groups = {}
    history = tuple(dict.fromkeys(history))
    for template, message in zip(templates, messages, strict=True):
        groups.setdefault(template, []).append(message)
    updates = {t: repair(t, xs, history) for t, xs in groups.items()}
    return [updates[t] for t in templates]


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Usage: python repair.py input.csv > output.csv")
    with open(sys.argv[1], encoding="utf-8-sig", newline="") as f:
        rows = csv.DictReader(f)
        fields = rows.fieldnames or []
        if not {"Content", "EventTemplate"} <= set(fields):
            sys.exit("Expected Content and EventTemplate columns")
        records = list(rows)
    templates = repair_batch((r["EventTemplate"] for r in records), (r["Content"] for r in records))
    sys.stdout.reconfigure(encoding="utf-8", newline="")
    writer = csv.DictWriter(sys.stdout, fieldnames=fields)
    writer.writeheader()
    for row, template in zip(records, templates):
        row["EventTemplate"] = template
        writer.writerow(row)
