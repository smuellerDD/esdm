#!/usr/bin/env python3
"""Generate the reference of the meson options from meson_options.txt.

    gen_meson_options.py [--check] [TOP]

TOP is the top directory of the ESDM tree (default: two levels above this
script). Writes doc/typst/chapters/build-options-list.typ: one section per
banner of meson_options.txt, one entry per option with its type, default,
range or choices and description. Also generates the verbatim excerpts in
the slides. With --check, writes nothing and exits 1 if either file differs.
"""

import os
import re
import sys

OUT = os.path.join("doc", "typst", "chapters", "build-options-list.typ")

SLIDES = os.path.join("doc", "typst", "presentations", "meson-excerpts.typ")

# Option name, Typst variable suffix and number of paragraphs where a
# slide shows only the start of the description.
EXCERPTS = {
    "sp80090c": ("sp80090c", None),
    "es_jent_ntg1": ("ntg1", 3),
    "ais2031_drg4": ("drg4", None),
    "threading_max_worker_threads": ("threads", None),
    "crypto_backend": ("backend", 2),
    "es_tpm2_entropy_rate": ("tpm2", None),
    "esdm-server-egd-pr-socket-path": ("egd-pr", None),
    "es_jent_instances": ("jent-instances", None),
}

# The headings of the banners of meson_options.txt; a banner not listed
# keeps its own words, less "configuration (options)".
HEADINGS = {
    "Jitter RNG entropy source configuration": "Jitter RNG",
    "CPU-based Entropy Source configuration options": "CPU Entropy Source",
    "Kernel RNG entropy source configuration (/dev/random)":
        "Kernel RNG Entropy Source",
    "Interrupt-based entropy source configuration":
        "Interrupt Entropy Source",
    "Scheduler-based entropy source configuration":
        "Scheduler Entropy Source",
    "eBPF-based entropy source configuration": "eBPF Entropy Sources",
    "/dev/hwrand-based Entropy Source configuration options":
        "Hardware RNG Entropy Source",
    "TPM 2.0 Entropy Source configuration options": "TPM 2.0 Entropy Source",
    "PKCS#11 and PC/SC Entropy Source configuration options":
        "PKCS#11 and PC/SC Entropy Sources",
    "Linux-kernel jitterentropy Entropy Source":
        "Kernel Jitter RNG Entropy Source",
    "External Entropy Source configuration options":
        "External Entropy Sources",
    "Common Options": "Seeding, Compliance and Threads",
    "Cryptographic backends configuration": "Cryptographic Backends",
    "Linux Interface Configuration": "Linux Interfaces and the Server",
    "Client-related Configuration": "Clients",
    "Server-related Configuration": "Server",
    "Auxiliary Options": "Auxiliary Programs",
    "Enable Test configuration": "Testing",
    "Fuzz testing": "Fuzzing",
}


class Parser:
    """The subset of the meson language meson_options.txt uses."""

    def __init__(self, text):
        self.s = text
        self.i = 0

    def ws(self):
        while self.i < len(self.s):
            if self.s[self.i].isspace():
                self.i += 1
            elif self.s[self.i] == "#":
                self.i = self.s.index("\n", self.i)
            else:
                break

    def value(self):
        self.ws()
        s, i = self.s, self.i
        if s.startswith("'''", i):
            end = s.index("'''", i + 3)
            self.i = end + 3
            return s[i + 3:end]
        if s[i] == "'":
            end = s.index("'", i + 1)
            self.i = end + 1
            return s[i + 1:end]
        if s[i] == "[":
            self.i += 1
            items = []
            while True:
                self.ws()
                if self.s[self.i] == "]":
                    self.i += 1
                    return items
                items.append(self.value())
                self.ws()
                if self.s[self.i] == ",":
                    self.i += 1
        m = re.compile(r"-?0x[0-9a-fA-F]+|-?\d+|true|false").match(s, i)
        if not m:
            raise ValueError("unexpected input at %r" % s[i:i + 40])
        self.i = m.end()
        tok = m.group(0)
        return {"true": True, "false": False}.get(tok, tok)

    def option(self):
        """Parses the arguments of option( up to its closing parenthesis."""
        name = self.value()
        kw = {}
        while True:
            self.ws()
            if self.s[self.i] == ")":
                self.i += 1
                return name, kw
            if self.s[self.i] == ",":
                self.i += 1
                continue
            m = re.compile(r"([a-z_]+)\s*:").match(self.s, self.i)
            self.i = m.end()
            kw[m.group(1)] = self.value()


def parse(text, excerpts=None):
    """Returns [(banner, [(name, kwargs)])] in the order of the file."""
    sections = []
    pos = 0
    # A banner: a title line between two rules, comment lines may follow it
    token = re.compile(r"^#{10,}\n# (.+)\n(?:#(?!#{9}).*\n)*#{10,}$|"
                       r"^\s*option\(", re.M)
    while True:
        m = token.search(text, pos)
        if not m:
            return sections
        if m.group(1):
            sections.append((m.group(1).strip(), []))
            pos = m.end()
            continue
        p = Parser(text)
        p.i = m.end()
        name, kw = p.option()
        sections[-1][1].append((name, kw))
        if excerpts is not None and name in EXCERPTS:
            start = m.end() - len("option(")
            prev = text.rfind("\n", 0, start - 1) + 1
            if text.startswith("# Option for:", prev):
                start = prev
            excerpts[name] = text[start:p.i]
        pos = p.i


def heading(banner):
    return HEADINGS.get(banner, re.sub(r"\s+configuration( options)?$", "",
                                       banner, flags=re.I))


def tstr(s):
    """A Typst string literal: its text is set as is, never as markup."""
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def blocks(desc):
    """The paragraphs and list items of a description, after its summary.

    meson shows the first line as the summary of an option; the rest are
    paragraphs separated by blank lines, items starting with "-" or "*", or
    indented lines that continue the item above.
    """
    lines = desc.strip("\n").split("\n")
    summary = lines[0].strip().rstrip(".")
    out, cur = [], None
    for line in lines[1:]:
        text = line.strip()
        if not text:
            cur = None
            continue
        item = re.match(r"^[-*]\s+(.*)", text)
        if item:
            cur = ["item", item.group(1)]
            out.append(cur)
        elif cur is None:
            cur = ["par", text]
            out.append(cur)
        else:
            cur[1] += " " + text
    return summary, out


def kind(kw):
    t = kw["type"]
    v = kw.get("value")
    if t == "boolean":
        return "boolean", "true" if v is True else "false"
    if t == "integer":
        rng = ""
        if "min" in kw or "max" in kw:
            rng = "%s to %s" % (kw.get("min", "…"), kw.get("max", "…"))
        return "integer" + (", " + rng if rng else ""), str(v)
    if t == "combo":
        return "one of " + ", ".join(kw["choices"]), v
    if t == "string":
        return "string", v if v else "(empty)"
    return t, v


def render(sections):
    out = [
        "// Generated by doc/tools/gen_meson_options.py from"
        " meson_options.txt -",
        "// do not edit: change meson_options.txt and run the script.",
        "#import \"../template.typ\": *",
        "",
        "#let option-entry(name, kind, default, summary, body) = block(",
        "  breakable: true, above: 1.7em, below: 0.6em, {",
        "    // The paragraphs of an entry stand closer than the entries",
        "    set par(spacing: 0.95em)",
        "    // meson_options.txt is plain text: set its powers and",
        "    // comparisons as mathematics",
        "    show regex(\"\\\\b\\\\d+\\\\*\\\\*\\\\d+\\\\b\"): it => {",
        "      let (b, e) = it.text.split(\"**\")",
        "      $#b^#e$",
        "    }",
        "    // a name in quotes is an option or a value",
        "    show regex(\"'[A-Za-z0-9/][A-Za-z0-9_./-]*'\"): it => {",
        "      raw(it.text.slice(1, -1))",
        "    }",
        "    show \">=\": sym.gt.eq",
        "    show \"<=\": sym.lt.eq",
        "    block(sticky: true, below: 0.55em, {",
        "      text(weight: \"semibold\", raw(name))",
        "      h(0.8em)",
        "      // The type and the default in the colors of the code: a",
        "      // feature violet, a boolean teal; a default that switches",
        "      // something on blue, one that switches it off gray",
        "      let type = kind.split(\",\").first().split(\" \").first()",
        "      let rest = kind.slice(type.len())",
        "      let type-fill = if type == \"feature\" { code-function }",
        "        else if type == \"boolean\" { code-type } else { ink-soft }",
        "      let on = default in (\"enabled\", \"true\")",
        "      let off = default in (\"disabled\", \"false\", \"(empty)\")",
        "      set text(size: 0.9em, fill: muted)",
        "      text(fill: type-fill, weight: \"semibold\", type)",
        "      [#rest · default ]",
        "      let fill = if on { accent-text } else if off { muted }",
        "        else { source-strong }",
        "      // not raw(): the template colors inline code itself",
        "      text(font: \"Source Code Pro\", size: 1.05em, fill: fill,",
        "        weight: if off { \"regular\" } else { \"semibold\" }, default)",
        "    })",
        "    pad(left: 1.4em, {",
        "      par(summary + \".\")",
        "      let set-one(e) = if e.at(0) == \"item\" { list(e.at(1)) }",
        "        else { par(e.at(1)) }",
        "      // The last two paragraphs stay together: the last one does",
        "      // not stand alone on a page",
        "      let n = calc.max(body.len() - 2, 0)",
        "      for e in body.slice(0, n) { set-one(e) }",
        "      if body.len() > n {",
        "        block(breakable: false, for e in body.slice(n) { set-one(e) })",
        "      }",
        "    })",
        "  })",
        "",
    ]
    for banner, options in sections:
        title = heading(banner)
        slug = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")
        out.append("== %s <sec:options-%s>" % (title, slug))
        out.append("")
        for name, kw in options:
            k, default = kind(kw)
            summary, body = blocks(kw.get("description", ""))
            items = ", ".join("(%s, %s)" % (tstr(a), tstr(b))
                              for a, b in body)
            out.append("#option-entry(%s, %s, %s, %s, (%s))" % (
                tstr(name), tstr(k), tstr(str(default)), tstr(summary),
                items + ("," if len(body) == 1 else "")))
            out.append("")
    return "\n".join(out)


def render_excerpts(excerpts):
    out = ["// Generated by doc/tools/gen_meson_options.py from meson_options.txt.",
           "// Do not edit. Update the option and run the generator.", ""]
    for name, (suffix, paragraphs) in EXCERPTS.items():
        source = "\n\n".join(excerpts[name].split("\n\n")[:paragraphs])
        out.append("#let meson-%s = (" % suffix)
        for line in source.splitlines():
            out.append("  %s," % tstr(line).replace("\t", "\\t"))
        out.extend([")", ""])
    return "\n".join(out)


def main(argv):
    check = "--check" in argv
    args = [a for a in argv[1:] if a != "--check"]
    top = os.path.abspath(args[0] if args else os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..", ".."))
    with open(os.path.join(top, "meson_options.txt"), encoding="utf-8") as f:
        excerpts = {}
        text = render(parse(f.read(), excerpts))
    status = 0
    for target, content in ((OUT, text), (SLIDES, render_excerpts(excerpts))):
        path = os.path.join(top, target)
        if not check:
            with open(path, "w", encoding="utf-8") as f:
                f.write(content)
            continue
        try:
            with open(path, encoding="utf-8") as f:
                current = f.read()
        except FileNotFoundError:
            current = None
        if current != content:
            print("%s is not current: run doc/tools/gen_meson_options.py"
                  % target, file=sys.stderr)
            status = 1
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv))
