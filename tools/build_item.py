#!/usr/bin/env python3
"""Build an item: items/<ID>/item.json -> data.js + index.html, and rebuild items/index.json + items/data.js.

Usage: python3 tools/build_item.py <ID>        (or --all)
The JSON is the source. data.js files are generated so pages work from file:// (no fetch). Never edit data.js by hand.
"""
import json, sys, html, pathlib, re

ROOT = pathlib.Path(__file__).resolve().parent.parent
ITEMS = ROOT / "items"
CATS = "STRIDE"
LEVELS = [(15, 5, "קריטי"), (10, 4, "גבוה"), (6, 3, "בינוני"), (3, 2, "נמוך-בינוני"), (0, 1, "נמוך")]


def level(l, i):
    x = l * i
    for th, n, he in LEVELS:
        if x >= th:
            return n, he


def validate(it):
    errs = []
    nodes = {n["id"] for n in it["dfd"]["nodes"]}
    mits = {m["id"] for m in it["mitigations"]["items"]}
    tids = set()
    for f in it["dfd"]["flows"]:
        if f["from"] not in nodes or f["to"] not in nodes:
            errs.append(f"flow {f['id']} has unknown node")
    for mode, L in it["dfd"]["layouts"].items():
        for n in nodes:
            if n not in L["nodes"]:
                errs.append(f"layout {mode} missing node {n}")
    for t in it["threats"]:
        tids.add(t["id"])
        if t["cat"] not in CATS: errs.append(f"threat {t['id']} bad cat")
        if t["node"] not in nodes: errs.append(f"threat {t['id']} unknown node")
        for m in t["mits"]:
            if m not in mits: errs.append(f"threat {t['id']} unknown mitigation {m}")
        for k in ("l", "i"):
            if not 1 <= t[k] <= 5 or not 1 <= t["res"][k] <= 5: errs.append(f"threat {t['id']} score out of range")
    for a in it["attack"]["items"]:
        for t in a["threats"]:
            if t not in tids: errs.append(f"attack {a['id']} unknown threat {t}")
    # glossary references
    blob = json.dumps(it, ensure_ascii=False)
    for ref in set(re.findall(r"\[\[([a-z0-9\-]+)", blob)):
        if ref not in it["glossary"]: errs.append(f"missing glossary term {ref}")

    def walk(n):
        for m in n.get("mits", []):
            if m not in mits: errs.append(f"tree {n['id']} unknown mitigation {m}")
        for c in n.get("children", []): walk(c)
    walk(it["tree"]["root"])
    # one quote, under 15 words
    q = it.get("quote")
    if q and len(q["text"].split()) >= 15: errs.append("quote too long")
    if "כתבה" in blob: errs.append('the word "כתבה" is not allowed')
    # v2 fields: everything a fresh chat could get wrong is checked here, not discovered in the browser
    if not it.get("docSummary"): errs.append("docSummary is required (Hebrew executive summary of the document)")
    base_terms = {"dfd-entity", "dfd-process", "dfd-store", "dfd-flow", "trust-boundary", "stride", "attack-tree",
                  "risk-matrix", "residual-risk", "scope", "main-threat", "op-ed"}
    for f in it.get("facts", []):
        if f.get("term") and f["term"] not in it["glossary"] and f["term"] not in base_terms:
            errs.append(f"fact {f['k']} unknown term {f['term']}")
    chars = {c["id"] for c in it.get("characters", [])}
    def who(x, where):
        if x and x not in chars: errs.append(f"{where}: unknown character {x}")
    for i, p in enumerate(it["minute"]):
        if isinstance(p, dict):
            who((p.get("voice") or {}).get("who"), f"minute[{i}].voice")
            scs = p.get("scene") or []
            for sc in (scs if isinstance(scs, list) else [scs]):
                if sc.get("type") not in ("route", "stats", "timeline", "versus", "chat", "cascade"):
                    errs.append(f"minute[{i}] unknown scene type {sc.get('type')}")
                if sc.get("type") == "cascade":
                    st = sc.get("stages") or []
                    if not 3 <= len(st) <= 6 or not all(x.get("label") for x in st):
                        errs.append(f"minute[{i}] cascade needs 3-6 stages, each with a label")
                for msg in sc.get("msgs", []): who(msg.get("who"), f"minute[{i}].chat")
    for a in it["assets"]["items"]: who(a.get("who"), f"asset {a['id']}")
    ids = nodes | {f["id"] for f in it["dfd"]["flows"]} | {"zone:" + b["id"] for b in it["dfd"]["boundaries"]}
    for i, st in enumerate(it["dfd"].get("steps", [])):
        for x in st.get("add", []) + st.get("focus", []):
            if x not in ids: errs.append(f"dfd.steps[{i}] unknown id {x}")
    rule = it["mitigations"].get("rule")
    if rule:
        n = len(rule["code"].split("\n"))
        for note in rule.get("notes", []):
            if not 1 <= note["line"] <= n: errs.append(f"rule note line {note['line']} outside 1..{n}")
        long = [i + 1 for i, l in enumerate(rule["code"].split("\n")) if len(l) > 66]
        if long: errs.append(f"rule code lines too long (>66 chars, cut at 1280): {long}")
    errs += validate_v22(it)
    return errs


# Abbreviations the engine itself explains (base glossary, STRIDE strip, ATT&CK section).
ENGINE_ABBR = {"STRIDE", "MITRE", "ATT&CK", "DFD"}
# Keys whose values are ids, code, URLs or English source text, not reader-facing Hebrew prose.
SKIP_KEYS = {"id", "node", "from", "to", "cat", "kind", "zone", "mits", "threats", "add", "focus", "layouts", "href", "preview",
             "url", "code", "en", "issue", "date", "type", "tone", "icon", "tag", "seed", "gate", "color", "initials", "side", "who",
             "source", "a11y", "ext"}
ABBR_RE = re.compile(r"(?<![A-Za-z0-9])([A-Z][A-Z0-9]*[A-Z](?:&[A-Z]+)?)(?![A-Za-z])")


def prose(x, key=None):
    if key in SKIP_KEYS:
        return
    if isinstance(x, str):
        yield x
    elif isinstance(x, dict):
        for k, v in x.items():
            if key == "attack" and k == "items":   # technique names are official English titles
                for a in v:
                    yield a.get("where", "")
                continue
            if key == "quote" and k == "text":     # the one English quote
                continue
            yield from prose(v, k)
    elif isinstance(x, list):
        for v in x:
            yield from prose(v, key)


def validate_v22(it):
    """v2.2 rules. Apply to cases from the 2026-12-12 issue on; older cases keep building unchanged."""
    errs = []
    f = it.get("frontier")
    if f is not None:
        for k, x in enumerate(f if isinstance(f, list) else [f]):
            for fld in ("name", "source", "what", "question"):   # optional: url, sourceShort (Hebrew source line for the docs)
                if not x.get(fld): errs.append(f"frontier[{k}] needs {fld}")
            if x.get("url") and not x["url"].startswith("https://"): errs.append(f"frontier[{k}] url must be https")
    if it.get("issue", "") < "2026-12-12":
        return errs
    # three-part takeaways: title, two lines, a real-life example
    for k, t in enumerate(it["takeaways"]):
        for fld in ("kind", "title", "text", "example"):
            if not t.get(fld): errs.append(f"takeaways[{k}] needs {fld} (title + two lines + example)")
    # WCAG 3 working draft, 2.2.3 Clear language: "Abbreviations explained".
    # Every Latin abbreviation in reader-facing text must be explained by a glossary entry (term or en) or by the engine.
    # Proper names that only look like abbreviations are declared in a11y.names, so the exception is visible and reviewed.
    known = set(ENGINE_ABBR) | set((it.get("a11y") or {}).get("names", []))
    for g in it["glossary"].values():
        known |= set(ABBR_RE.findall(g.get("term", "") + " " + g.get("en", "")))
    texts = list(prose(it))
    # an expansion in place also counts: Hebrew words followed by the abbreviation in parentheses, e.g. "בקרים (PLC)"
    for txt in texts:
        known |= set(re.findall(r"[\u0590-\u05FF][^()]{2,}\(([A-Z][A-Z0-9]*[A-Z])\)", txt))
    missing = {}
    for txt in texts:
        for a in ABBR_RE.findall(re.sub(r"\[\[[a-z0-9\-]+\|?", "", txt)):
            if a not in known: missing.setdefault(a, txt[:40])
    for a, ctx in sorted(missing.items()):
        errs.append(f'abbreviation "{a}" is not explained (WCAG 3 WD 2.2.3): add a glossary term, or a11y.names if it is a name. Context: {ctx}')
    return errs


def entry(it):
    cats = {}
    for t in it["threats"]:
        cats[t["cat"]] = cats.get(t["cat"], 0) + 1
    n, he = level(it["risk"]["l"], it["risk"]["i"])
    return {
        "id": it["id"], "issue": it["issue"], "title": it["title"], "subtitle": it["subtitle"], "summary": it["summary"],
        "region": it["region"], "country": it.get("country"), "domain": it["domain"], "tags": it.get("tags", []),
        "risk": {"l": it["risk"]["l"], "i": it["risk"]["i"], "n": n, "label": "סיכון " + he},
        "threatCount": len(it["threats"]), "cats": {c: cats[c] for c in CATS if c in cats},
        "keyMetric": it.get("keyMetric"), "og": f"items/{it['id']}/og.png",
    }


def build(item_id):
    d = ITEMS / item_id
    it = json.loads((d / "item.json").read_text(encoding="utf-8"))
    errs = validate(it)
    if errs:
        print("\n".join("ERROR: " + e for e in errs)); sys.exit(1)
    (d / "data.js").write_text("/* generated from item.json by tools/build_item.py, do not edit */\nwindow.DESK_ITEM = "
                               + json.dumps(it, ensure_ascii=False) + ";\n", encoding="utf-8")
    tpl = (ROOT / "tools" / "item-template.html").read_text(encoding="utf-8")
    page = (tpl.replace("{{ID}}", it["id"]).replace("{{TITLE}}", html.escape(it["title"]))
               .replace("{{SUMMARY}}", html.escape(it["summary"])))
    (d / "index.html").write_text(page, encoding="utf-8")
    print("built", item_id)


def rebuild_index():
    items = []
    for p in sorted(ITEMS.glob("*/item.json")):
        items.append(entry(json.loads(p.read_text(encoding="utf-8"))))
    # Keep entries of items that are not in this checkout (overlay builds ship only the new item folder).
    have = {e["id"] for e in items}
    old = ITEMS / "index.json"
    if old.exists():
        for e in json.loads(old.read_text(encoding="utf-8")).get("items", []):
            if e["id"] not in have and not (ITEMS / e["id"] / "item.json").exists():
                items.append(e)
    items.sort(key=lambda e: (e["issue"], e["id"]), reverse=True)
    idx = {"site": "attack-surface", "format": "TM", "items": items}
    (ITEMS / "index.json").write_text(json.dumps(idx, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (ITEMS / "data.js").write_text("/* generated from items/index.json by tools/build_item.py, do not edit */\nwindow.DESK_INDEX = "
                                   + json.dumps(idx, ensure_ascii=False) + ";\n", encoding="utf-8")
    print("index:", len(items), "items")


if __name__ == "__main__":
    args = sys.argv[1:]
    ids = [p.parent.name for p in ITEMS.glob("*/item.json")] if (not args or args[0] == "--all") else args
    for i in ids:
        build(i)
    rebuild_index()
