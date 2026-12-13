// What the three documents of the ESDM share on their title pages.
#import "inputs.typ": *

// The box keeps the line break of the title page in front of "DRNG Manager",
// as on the title slide.
#let esdm-title = [Entropy Source and #box[DRNG Manager] (ESDM)]
#let esdm-authors = (
  ("Stephan Müller", "smueller@chronox.de"),
  ("Markus Theil", "theil.markus@gmail.com"),
)
#let esdm-release = [ESDM #esdm-version]
