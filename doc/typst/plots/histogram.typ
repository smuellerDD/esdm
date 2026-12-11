// Histograms of the raw noise source data (the kernel module of chapter 3
// and the eBPF entropy sources of chapter 4), rendered with R:
// plots/histogram.R draws plots/<name>.svg from data/<name>.csv and the
// summary in data/meta.csv (doc/typst/Makefile).
//
// Usage: #import "../plots/histogram.typ": histogram
//        #figure(histogram("kvm-kmod-irq-flood"), caption: [...])

#let histogram(name, width: 345.6pt) = image("/plots/" + name + ".svg",
  width: width)
