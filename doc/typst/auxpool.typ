// Diagrams of the auxiliary pool (esdm/esdm_es_aux.c) that are drawn to
// scale: the entropy accounting from the credited input to the chunks of
// output, and the time line of the retirement of a block. Bars are as wide
// as the bits or seconds they stand for.
//
//   #aux-accounting()
//   #aux-retirement()
//
// The colors are those of palette.typ in their roles: slate for the data of
// the writers, blue for the processing of the ESDM, red and dashed for the
// retirement. Every bar carries its meaning as text.

#import "palette.typ": *
#import "template.typ": sans-font

#let bar-height = 20pt
#let bar-stroke = 0.6pt + ink-soft
#let gone-stroke = (paint: alert, thickness: 0.8pt, dash: (3pt, 2pt))

// A bar of the given share of the full width.
#let bar(share, fill, body, stroke: bar-stroke) = box(width: share * 100%,
  height: bar-height, fill: fill, stroke: stroke,
  align(center + horizon, body))

// One row: its name on the left, bars on the right, from the left edge.
#let bar-row(name, ..bars) = (
  align(right + horizon, text(fill: muted, name)),
  align(left, box(width: 100%, bars.pos().join())),
)

// The accounting of one block for the oversampling `osr` (0 or 64 bits):
// 576 bits are the full width.
#let accounting-case(title, osr) = {
  let unit = 1 / 576
  let rows = (
    ..bar-row([Credited input],
      bar(512 * unit, surface)[512 bits],
      ..if osr > 0 { (bar(osr * unit, rule)[#osr],) }),
    ..bar-row([Block], bar(512 * unit, accent-soft)[512 bits with full
      entropy]),
    ..bar-row([Chunks of output],
      bar(256 * unit, accent-soft)[256 bits, credit 256],
      bar(256 * unit, accent-soft)[256 bits, credit 256]),
  )
  stack(spacing: 5pt,
    text(size: 8.5pt, weight: "semibold", title),
    grid(columns: (7.2em, 1fr), column-gutter: 0.7em, row-gutter: 9pt,
      ..rows),
  )
}

#let aux-accounting() = {
  set text(font: sans-font, size: 8pt, fill: ink)
  block(width: 100%, breakable: false, stack(spacing: 14pt,
    accounting-case([With the oversampling: input credited with 576 bits, of
      them 64 bits of oversampling, for one block], 64),
    accounting-case([Without the oversampling: input credited with 512 bits
      for one block], 0),
  ))
}

// The time line of a block whose first credited data arrived at 0 s, for the
// maximum age `max-age` in seconds: the block is retired in the last
// eighth, the input hash is emptied at the maximum age.
#let aux-retirement(max-age: 1200) = {
  set text(font: sans-font, size: 8pt, fill: ink)
  let fuzz = calc.floor(max-age / 8)
  let early = max-age - fuzz
  // A count of seconds with the thousands separator of the document.
  let seconds(n) = {
    let digits = str(n)
    let out = ""
    for (i, d) in digits.clusters().enumerate() {
      if i > 0 and calc.rem(digits.len() - i, 3) == 0 { out += "," }
      out += d
    }
    [#out s]
  }
  // A label at the share `pos` of the width: centered on it, or with its
  // left or right edge on it.
  let tick(pos, label, side: center) = {
    let width = 9em
    let dx = if side == left { 0em } else if side == right { -width }
      else { -width / 2 }
    place(left + top, dx: pos * 100% + dx, box(width: width,
      align(side, label)))
  }
  let row(..ticks) = box(width: 100%, height: 1.2em, ticks.pos().join())
  block(width: 100%, breakable: false, pad(x: 1em, stack(spacing: 4pt,
    row(tick(0, [First credit], side: left),
      tick(1, [Maximum age], side: right)),
    align(left, box(width: 100%, {
      bar(early / max-age, accent-soft)[Block delivers its entropy]
      bar(fuzz / max-age, background, stroke: gone-stroke)[Retired here]
    })),
    row(tick(0, [0 s], side: left),
      tick(early / max-age, seconds(early), side: right),
      tick(1, seconds(max-age), side: right)),
    v(4pt),
    align(left, bar(1, surface)[Input hash: keeps its credit until the
      maximum age, unless it is closed into a block before]),
    v(2pt),
    align(left, text(fill: muted)[Retired here: at the maximum age less the
      fuzz of 0 to #seconds(fuzz), which is drawn for each block.]),
  )))
}
