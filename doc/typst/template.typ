// Document template of the ESDM documents: the design document, the
// formal verification report and the manual.
//
// The numbering follows the LaTeX article class the document was originally
// typeset with - numbered sections, figures and equations numbered per
// section -, the look is a calmer, more open one: one type family throughout -
// the text in Source Serif 4 at 10pt with generous leading and spacing between
// paragraphs instead of indents, headings, captions, the title page and the
// running header in Source Sans 3 - the face of the slides -, code in Source
// Code Pro, formulas in STIX Two Math, whose letters match the serif; side
// margins of 28 mm for lines of some 90 characters; dark slate with one blue
// accent; chapters open a page under a large chapter number; tables with
// horizontal rules only and a light blue header row; code in soft grey cards.

#import "inputs.typ": esdm-version
// The paper size, a4 or us-letter, an input of doc/typst/Makefile.
#let paper = sys.inputs.at("paper", default: "a4")
#assert(paper in ("a4", "us-letter"),
  message: "paper must be a4 or us-letter, not " + paper)

#let body-font = "Source Serif 4"
#let sans-font = "Source Sans 3"
#let mono-font = "Source Code Pro"
#let math-font = "STIX Two Math"

#import "palette.typ": *
#import "icons.typ": icon, yes, warning-note
#import "acronyms.typ": ac, acs, in-lists, in-table, init-acronyms
#import "acronyms.typ": acronym-index
// The roles of the palette here: accent-text for blue text, accent for
// blue rules, bullets and the band of the title page.
#let accent-light = accent-faint
#let hairline = rule
#let code-fill = surface-code
#let code-stroke = line-color

// What the running header names on the left of every page
#let doc-title = state("esdm-doc-title", none)

// Paragraph with a run-in heading (LaTeX \paragraph). With keep: true it
// stays on the page of what follows it, e.g. the listing it introduces.
#let paragraph(keep: false, title, body) = block(width: 100%, above: 1.4em,
  below: 1.15em, sticky: keep,
  par(first-line-indent: 0pt)[#text(font: sans-font, weight: "semibold",
    fill: ink, title)#h(0.8em)#body])

// Boxes that set a passage apart from the running text: a tinted block with
// a rule at its left and a small label. A requirement taken from a standard
// is blue, the reason for a security measure gray, the findings of a model
// warm.
#let callout(title, fill, rule-color, label-color, body) = block(
  width: 100%, above: 1.4em, below: 1.25em, fill: fill,
  stroke: (left: 2.5pt + rule-color), inset: (x: 10pt, y: 8pt),
  radius: (right: 3pt), {
    set par(first-line-indent: 0pt)
    block(below: 0.55em, sticky: true, text(font: sans-font, size: 9pt,
      weight: "semibold", fill: label-color, upper(title)))
    body
  })
#let requirement(title: [Requirement], body) = callout(title, accent-faint,
  accent, accent-text, body)
#let reason(title: [Reason], body) = callout(title, surface, muted, ink-soft,
  body)
#let finding(title: [Findings], body) = callout(title, source-soft,
  source-strong, source-strong, body)

// A subsection of the common structure of the entropy source sections
// (section @sec:es-structure): numbered and referable, not in the outline.
#let es-item(title) = heading(level: 3, outlined: false, title)

// A table set smaller than the body text, for tables with many columns or
// long cells. The size is changed here and not at the place of use:
//   #figure({ show: small-table; table(...) }, caption: [...])
// With hyphenate: true, narrow columns break long words. With dense: true,
// the cells of a table of many numeric columns stand closer together.
#let small-table-size = 9pt
#let small-table(hyphenate: auto, dense: false, body) = {
  set text(size: small-table-size, hyphenate: hyphenate)
  set par(justify: false, first-line-indent: 0pt)
  set table(inset: (x: 3.5pt, y: 4.5pt)) if dense
  // Long cells are read from their first line
  set table(align: left + top)
  // A header breaks between words only, or at a soft hyphen
  show table.cell.where(y: 0): set text(hyphenate: false)
  body
}

// Number of the current section, used for per-section numbering.
#let section-number(loc) = {
  let h = counter(heading).at(loc)
  if h.len() == 0 { 0 } else { h.first() }
}

// Format a per-section number "S.N" for a counter value at a location.
#let per-section(kind-counter, loc, fmt: "1.1") = {
  let s = counter(heading).at(loc)
  let n = kind-counter.at(loc).first()
  numbering(fmt, if s.len() == 0 { 0 } else { s.first() }, n)
}

// The documents of the set: the design document, the manual and the
// formal verification report. A reference to a label of another document shows
// its number there and the short name of that document, "3.2 (Design)".
// The numbers come from $(BUILD)/xref/<id>.json, which the Makefile writes
// with typst eval from the metadata <xref-export> of each document and
// names with the input xref; without the input, as in that run, a
// foreign reference shows a placeholder.
#let doc-set = (
  design: [Design],
  "formal-verification": [Formal Verification],
  manual: [Manual],
)
#let doc-id = state("esdm-doc-id", none)
#let xref-dir = sys.inputs.at("xref", default: none)
#let xref-maps = if xref-dir == none { (:) } else {
  doc-set.keys().map(d => (d, json(xref-dir + "/" + d + ".json"))).to-dict()
}
// The document and the number of a label that this document does not
// have, or none.
#let xref-foreign(label) = {
  let key = str(label)
  for (d, map) in xref-maps {
    if key in map { return (doc: d, num: map.at(key)) }
  }
  if xref-dir == none and key.find(regex("^(sec|tab|fig|eq|lst):")) != none {
    return (doc: none, num: "?")
  }
  none
}
#let xref-show(ext) = if ext.doc == none { ext.num } else {
  [#ext.num~(#doc-set.at(ext.doc))]
}

// Reference to an equation without parentheses ("equation 2.3").
#let eqref(label) = context {
  let els = query(label)
  if els.len() == 0 { return xref-show(xref-foreign(label)) }
  let el = els.first()
  link(el.location(), per-section(counter(math.equation), el.location()))
}

// The numbers of the labelled headings, figures, tables, listings and
// equations of this document, as the other documents show them.
#let xref-export() = context {
  let nums = (:)
  for el in query(selector(heading).or(figure).or(math.equation)) {
    if not el.has("label") { continue }
    let loc = el.location()
    let num = if el.func() == heading {
      if el.numbering == none { continue }
      numbering(el.numbering, ..counter(heading).at(loc))
    } else if el.func() == math.equation {
      per-section(counter(math.equation), loc)
    } else if el.kind == table {
      str(counter(figure.where(kind: table)).at(loc).first())
    } else if el.kind == "part" { continue } else {
      per-section(counter(figure.where(kind: el.kind)), loc)
    }
    nums.insert(str(el.label), num)
  }
  [#metadata(nums) <xref-export>]
}

// The number of a heading as it is displayed.
#let heading-number(h) = numbering(h.numbering,
  ..counter(heading).at(h.location()))

// A part of the document: a page of its own under "Part I", "Part II", and an
// entry of the contents. The chapters number on through the parts; a hidden
// figure of kind "part" carries the entry, as an outline lists only headings
// and figures.
#let part(title) = page(header: none, footer: none, {
  place(hide(figure(kind: "part", supplement: [Part], numbering: "I",
    caption: title, outlined: true, [])))
  v(1fr)
  text(font: sans-font, size: 11pt, weight: "semibold", fill: accent-text,
    tracking: 0.14em, upper[Part #context counter(figure.where(kind:
      "part")).display("I")])
  v(8pt)
  text(font: sans-font, size: 30pt, weight: "bold", fill: ink, title)
  v(10pt, weak: true)
  line(length: 44pt, stroke: 3pt + accent)
  v(2fr)
})

// A title of the front matter (contents, lists): set like a chapter title,
// but no heading - it neither numbers nor appears in the outline.
// sticky: a title is never the last line of a page
#let front-title(body) = block(below: 1.4em, sticky: true, {
  text(font: sans-font, size: 22pt, weight: "semibold", fill: ink, body)
  v(6pt, weak: true)
  line(length: 36pt, stroke: 2.5pt + accent)
})

// The running header: the kind of the document on the left, the chapter
// on the right, over a hairline; none on the title page and on the first
// page of a chapter.
#let running-header = context {
  let page = here().page()
  if page == 1 { return }
  if query(heading.where(level: 1)).any(h => h.location().page() == page) {
    return
  }
  let chapters = query(heading.where(level: 1).before(here()))
    .filter(h => h.outlined)
  set text(font: sans-font, size: 8.5pt, fill: muted)
  grid(columns: (1fr, auto), column-gutter: 1em,
    doc-title.get(),
    // no chapter over the lists at the end of the document
    if chapters.len() > 0 and not in-lists.get() {
      let chapter = chapters.last()
      if chapter.numbering != none [#heading-number(chapter)#h(0.6em)]
      chapter.body
    })
  v(-5pt)
  line(length: 100%, stroke: 0.4pt + hairline)
}

#let running-footer = context {
  if here().page() == 1 { return }
  set text(font: sans-font, size: 9pt, fill: muted)
  align(center, counter(page).display("1"))
}

// The numbering of figures, tables and equations and the references to
// them.
#let numbering-rules(body) = {
  set heading(numbering: "1.1.1")
  set figure(numbering: n => context {
    let s = counter(heading).get()
    numbering("1.1", if s.len() == 0 { 0 } else { s.first() }, n)
  })
  show figure.where(kind: table): set figure(numbering: "1")
  show figure.where(kind: table): set figure.caption(position: top)
  // Long tables continue on the next page instead of leaving a gap; cells
  // are set ragged, as justified narrow columns hyphenate.
  show figure.where(kind: table): set block(breakable: true)
  show table: set par(justify: false)
  // #ac() gives the short form in a table (acronyms.typ)
  show figure.where(kind: table): it => {
    in-table.update(true)
    it
    in-table.update(false)
  }
  // A row moves to the next page as a whole: a cell cut in two is read
  // against the wrong line of its neighbours.
  set table.cell(breakable: false)
  set math.equation(numbering: n => context {
    let s = counter(heading).get()
    text(fill: muted, numbering("(1.1)", if s.len() == 0 { 0 } else {
      s.first() }, n))
  })
  // References show the bare number: the text says "figure 2.1",
  // "section 2.2" or "chapter 3" itself.
  set ref(supplement: none)
  show ref: it => {
    let el = it.element
    let ext = if el == none { xref-foreign(it.target) }
    if ext != none {
      xref-show(ext)
    } else if el != none and el.func() == math.equation {
      link(el.location(), per-section(counter(math.equation), el.location()))
    } else if el != none and el.func() == figure and el.kind == image {
      link(el.location(),
        per-section(counter(figure.where(kind: image)), el.location()))
    } else { it }
  }
  body
}

// The authors as (name, e-mail) pairs: the title page marks each name with
// asterisks and gives the address in a footnote.
#let author-names(authors) = authors.map(a => a.at(0))

#let paged-doc(id, kind, title, authors, release, abstract, status,
  body) = {
  assert(id in doc-set, message: "unknown document " + repr(id))
  set document(title: [#title: #kind], author: author-names(authors))
  doc-title.update(kind)
  doc-id.update(id)
  init-acronyms()
  set page(
    paper: paper,
    margin: (x: 28mm, top: 30mm, bottom: 27mm),
    header-ascent: 40%,
    footer-descent: 40%,
    header: running-header,
    footer: running-footer,
  )
  set text(font: body-font, size: 10pt, lang: "en", fill: ink,
    number-type: "lining")
  // No single line of a paragraph alone at the end or the top of a page
  set text(costs: (widow: 1000%, orphan: 1000%))
  set par(justify: true, leading: 0.74em, spacing: 1.15em,
    first-line-indent: 0pt)
  // Typst sets raw text at 0.8em: Source Code Pro at 0.92 of the text
  // matches the x-height of Source Serif 4.
  show raw: set text(font: mono-font, size: 1.15em)
  // Highlighting in the colors of the palette, in gray for the grayscale
  // variant, with syntaxes for the languages Typst ships none for.
  set raw(theme: raw-theme, syntaxes: ("syntaxes/tla.sublime-syntax",
    "syntaxes/console.sublime-syntax", "syntaxes/meson.sublime-syntax",
    "syntaxes/strongswan.sublime-syntax"))
  // The grayscale variant shows the gray renderings of the figures and the
  // plots, <dir>/<name>.gray.svg of doc/tools/gray_svg.py.
  show image: it => {
    let src = it.source
    if (not grayscale or type(src) != str or not src.ends-with(".svg")
        or src.ends-with(".gray.svg")) { return it }
    let parts = src.split("/")
    image("/" + parts.at(-2) + "/" + parts.last().slice(0, -4) + ".gray.svg",
      width: it.at("width", default: auto),
      height: it.at("height", default: auto),
      alt: it.at("alt", default: none))
  }
  show raw.where(block: true): set par(justify: false, leading: 0.55em)
  // A short listing stays on one page: two or three of its lines alone on
  // the next page are not read with it.
  show raw.where(block: true): it => block(width: 100%, fill: code-fill,
    stroke: 0.5pt + code-stroke, radius: 3pt, inset: (x: 9pt, y: 7pt),
    breakable: it.lines.len() > 14, it)
  // Long identifiers may break after an underscore or a slash rather than
  // stretching the line, but not at their end, which would push the
  // punctuation after them, e.g. a ")", to the next line alone. A line
  // break of the source inside inline code is a space, not a forced break.
  show raw.where(block: false): it => text(font: mono-font,
    fill: ink-soft,
    it.text.replace(regex("\s*\n\s*"), " ")
      .replace("_", "_\u{200B}").replace("/", "/\u{200B}")
      .trim("\u{200B}", at: end))
  show math.equation: set text(font: math-font)
  show math.equation.where(block: true): set block(above: 1.1em,
    below: 1.1em)

  set list(indent: 0.3em, body-indent: 0.6em, spacing: 0.8em,
    // The third marker is drawn: Source Serif 4 has no white bullet.
    marker: (text(fill: accent)[•], text(fill: muted)[–],
      box(height: 0.6em, align(horizon,
        circle(radius: 1.4pt, stroke: 0.6pt + muted)))))
  set enum(indent: 0.2em, body-indent: 0.6em, spacing: 0.8em, full: true,
    numbering: (..ns) => {
      let ns = ns.pos()
      text(fill: accent-text, numbering(("1.", "(a)", "i.").at(
        calc.min(ns.len(), 3) - 1), ns.last()))
    })
  set terms(separator: h(0.6em), hanging-indent: 1.5em, spacing: 0.7em)
  show terms.item: it => block(width: 100%)[#text(font: sans-font, weight: "semibold",
    fill: ink, it.term)#h(0.6em)#it.description]
  show list: set block(above: 0.95em, below: 0.95em)
  show enum: set block(above: 0.95em, below: 0.95em)
  show strong: set text(fill: ink)

  show link: it => if type(it.dest) == str {
    text(fill: accent-text, it)
  } else { it }

  show: numbering-rules

  // Headings in Source Sans 3: a chapter opens a page, under its number in
  // semibold blue - "Appendix A" in the appendix -, the others carry their
  // number in blue in front of a hanging title.
  show heading: set text(font: sans-font, fill: ink)
  show heading: it => {
    let size = (14pt, 11.5pt, 10.5pt).at(calc.min(it.level, 4) - 2,
      default: 10.5pt)
    set text(size: size, weight: "semibold")
    set par(first-line-indent: 0pt, justify: false, leading: 0.5em)
    block(above: if it.level == 2 { 2em } else { 1.7em },
      below: if it.level == 2 { 1em } else { 0.85em },
      sticky: true,
      if it.numbering != none {
        grid(columns: (auto, 1fr), column-gutter: 0.75em,
          text(fill: accent-text, counter(heading).display(it.numbering)),
          it.body)
      } else { it.body })
  }
  // Figures and equations are numbered per chapter.
  show heading.where(level: 1): it => {
    counter(figure.where(kind: image)).update(0)
    counter(math.equation).update(0)
    pagebreak(weak: true)
    set par(first-line-indent: 0pt, justify: false, leading: 0.4em)
    block(above: 0pt, below: 2.4em, sticky: true, {
      v(26pt)
      if it.numbering != none {
        let num = counter(heading).display(it.numbering)
        if type(it.numbering) == str and it.numbering.starts-with("A") {
          text(size: 10pt, weight: "semibold", fill: accent-text,
            tracking: 0.12em, upper[Appendix])
          v(2pt)
        }
        text(size: 36pt, weight: "semibold", fill: accent-text, num)
        v(10pt, weak: true)
      }
      text(size: 24pt, weight: "semibold", it.body)
      v(12pt, weak: true)
      line(length: 36pt, stroke: 2.5pt + accent)
    })
  }
  set figure(gap: 1em)
  // A figure floats only where its place of use says so (placement: auto):
  // floating all figures puts some in front of their predecessor. The
  // clearance keeps a heading below a floated caption apart from it.
  set place(clearance: 2.2em)
  show figure: set block(above: 1.8em, below: 1.8em)
  show figure.caption: it => {
    set text(size: 9.5pt)
    set par(justify: false, leading: 0.55em)
    let label = text(font: sans-font, weight: "semibold", fill: accent-text,
      [#it.supplement #context it.counter.display(it.numbering)])
    block(width: 100%, sticky: true, align(center, [#label#h(0.5em)#it.body]))
  }
  // Tables: horizontal rules only, a light blue header row in Source Sans
  // 3 semibold.
  // Cells are set left and centered on their row; small-table sets them
  // to the top.
  set table(
    align: left + horizon,
    stroke: (x, y) => (top: if y == 0 { 0.8pt + ink } else {
      0.4pt + hairline }, bottom: 0.8pt + ink, left: none, right: none),
    fill: (x, y) => if y == 0 { accent-light },
    inset: (x: 6pt, y: 4.5pt),
  )
  show table.cell.where(y: 0): set text(font: sans-font, weight: "semibold",
    fill: ink)
  set footnote.entry(separator: line(length: 30%, stroke: 0.5pt + hairline),
    gap: 0.5em)
  show footnote.entry: set text(size: 8.5pt)
  show footnote.entry: set par(first-line-indent: 0pt, leading: 0.5em)

  // The title page: a blue band on top, the title in Source Sans 3 with a
  // short blue line under it, author and version, the abstract on a light
  // blue card at the foot of the page.
  page(margin: (x: 28mm, top: 0pt, bottom: 25mm), header: none,
    footer: none, {
    set par(first-line-indent: 0pt, justify: false)
    // In the grayscale variant a light band rather than a black one
    place(top + left, dx: -28mm, rect(width: 100% + 56mm, height: 9mm,
      fill: if grayscale { faint } else { accent }))
    // The status of a document that is not final: a bar across the upper
    // right corner, as high as the band and in the warm tone of the
    // findings. Its text states the status; the color only draws the eye.
    // The middle of the bar runs from the upper edge to the right edge,
    // each 74mm from the corner.
    if status != none {
      place(top + right, dx: 61mm, dy: 32.5mm, rotate(45deg,
        rect(width: 140mm, height: 9mm, fill: source, inset: 0pt,
          align(center + horizon, text(font: sans-font, size: 10pt,
            weight: "semibold", fill: ink, tracking: 0.14em,
            upper(status))))))
    }
    v(62mm)
    text(font: sans-font, size: 10pt, weight: "semibold", fill: accent-text,
      tracking: 0.14em, upper(kind))
    v(6mm)
    block(text(font: sans-font, size: 32pt, weight: "bold", fill: ink,
      title))
    v(5mm)
    line(length: 44pt, stroke: 3pt + accent)
    v(9mm)
    {
      // Symbols instead of numbers, only here: the footnotes of the text
      // start at 1 again after the title page.
      set footnote(numbering: n => "*" * n)
      text(font: sans-font, size: 13pt, fill: ink,
        authors.map(a => [#a.at(0)#footnote(raw(a.at(1)))]).join(", "))
    }
    v(3mm)
    text(font: sans-font, size: 11.5pt, fill: muted, release)
    v(1fr)
    if abstract != none {
      block(width: 100%, fill: accent-light, radius: 4pt, inset: 14pt, {
        text(font: sans-font, size: 9pt, weight: "semibold", fill: accent-text,
          tracking: 0.12em, upper[Abstract])
        v(4pt)
        set text(size: 9.5pt)
        set par(justify: true, leading: 0.6em)
        abstract
      })
    }
  })

  counter(footnote).update(0)

  // Table of contents.
  {
    set par(first-line-indent: 0pt, justify: false)
    front-title[Contents]
    show outline.entry.where(level: 1): it => {
      v(0.78em, weak: true)
      link(it.element.location(), text(font: sans-font, weight: "semibold",
        fill: ink, it.indented(text(fill: accent-text, it.prefix()),
        [#it.body()#h(1fr)#it.page()])))
    }
    // A part: its number and title above its chapters, no page number
    show outline.entry: it => {
      if it.element.func() != figure or it.element.kind != "part" {
        return it
      }
      v(1.8em, weak: true)
      // sticky: not the last line of a page, apart from its chapters
      block(sticky: true, above: 0pt, below: 0.4em,
        link(it.element.location(), text(font: sans-font, size: 10pt,
          weight: "semibold", fill: accent-text, tracking: 0.12em,
          upper[Part #numbering("I", ..it.element.counter.at(
            it.element.location()))#h(0.8em)#it.element.caption.body])))
    }
    set outline.entry(fill: box(width: 1fr, repeat(gap: 0.5em,
      text(fill: hairline)[.])))
    // The entries stand slightly closer than lines of text
    show outline.entry: set block(spacing: 0.6em)
    outline(title: none, indent: auto, depth: 3,
      target: selector(heading).or(figure.where(kind: "part")))
    pagebreak(weak: true)
  }

  body

  // The lists of figures, tables and listings close the document.
  {
    set par(first-line-indent: 0pt, justify: false)
    // Set before the page break, for the running header of the first page
    in-lists.update(true)
    pagebreak(weak: true)
    // Entries of the lists of figures and tables: number, caption, dots.
    show outline.entry: it => {
      if it.element.func() != figure { return it }
      let loc = it.element.location()
      let num = if it.element.kind == table {
        str(counter(figure.where(kind: table)).at(loc).first())
      } else {
        per-section(counter(figure.where(kind: it.element.kind)), loc)
      }
      block(above: 0.42em, below: 0.42em, link(loc, grid(
        columns: (2.6em, 1fr),
        text(font: sans-font, fill: accent-text, num),
        // A caption that fills its last line keeps a space to the page
        par(justify: false, leading: 0.45em)[#it.element.caption.body#h(0.5em)#box(width: 1fr,
          repeat(gap: 0.5em, text(fill: hairline)[.]))#it.page()])))
    }
    front-title[List of Figures]
    outline(title: none, target: figure.where(kind: image))
    v(0.9em)
    front-title[List of Tables]
    outline(title: none, target: figure.where(kind: table))
    // Only a document with listings has their list
    context if query(figure.where(kind: raw)).len() > 0 {
      v(0.9em)
      front-title[List of Listings]
      outline(title: none, target: figure.where(kind: raw))
    }
    in-lists.update(false)
  }
  xref-export()
}

// A document of the set: id is its key in doc-set, kind its name on the
// title page and in the running header. status marks a document that is
// not final, on a bar across a corner of the title page.
#let esdm-doc(
  id: none,
  kind: none,
  title: none,
  authors: (),
  release: none,
  abstract: none,
  status: none,
  body,
) = paged-doc(id, kind, title, authors, release, abstract, status, body)

// Switch to appendix numbering (A, B, ...).
#let appendix(body) = {
  counter(heading).update(0)
  set heading(numbering: "A.1")
  body
}
