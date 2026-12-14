# Thesis

LaTeX sources of the Bachelor's thesis *Admission Control for Industrial Edge* (Technical University of Munich, February 2025).
The built document is [`build/main.pdf`](build/main.pdf); the [repository README](../README.md) summarizes it.

## Building

With Docker, no local TeX installation is needed:

```sh
make docker
```

This runs `latexmk` with `pdflatex` and `biber` in a TeX Live image pinned by digest and writes `build/main.pdf`.
With a local TeX Live that includes `biber` and minted's `latexminted`, `make` does the same.

## Structure

```text
main.tex           master document and metadata
settings.tex       packages and citation style
pages/             title page, abstract, acknowledgements, declaration
chapters/          the chapters, from the introduction to the appendix
figures/, logos/   graphics
bibliography.bib   references
```

## Template

The LaTeX scaffolding comes from the [TUM thesis template](https://github.com/TUM-Dev/tum-thesis-latex) by Florian Walch and contributors, under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/); [`TEMPLATE.md`](TEMPLATE.md) is its original README.
That licence covers the template, not the content of the thesis.
