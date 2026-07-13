# Admission Control for Industrial Edge

Bachelor's thesis *"Admission Control for Industrial Edge"* by Lukas Häußler, written at the Chair of Software & Systems Engineering (TUM) in collaboration with Siemens AG.
Examiner: Prof. Dr. Alexander Pretschner. Supervisor: Dr. Patrick Stöckle. Submitted 28 February 2025.

This repository holds the LaTeX sources of the thesis.
The compiled document is at [`build/main.pdf`](build/main.pdf).

## Abstract

Industrial Edge (IE) computing enables low-latency data processing at the edge, but the lack of robust runtime security mechanisms lets unauthorized or misconfigured containers compromise industrial systems.
This work evaluates whether [`ctrdac`](https://github.com/google/ctrdac), a lightweight proxy between `dockerd` and `containerd`, can intercept container creation requests and validate them against policies defined with the Open Policy Agent (OPA).

Using a controlled setup provisioned with Terraform and deployed with Ansible, the evaluation shows that `ctrdac` detects and blocks 100% of the tested security violations when translations between OCI specifications and Kubernetes `AdmissionReview` objects are available, but 63.2% of violations remain undetected when those translations are missing.

## Companion repositories

The practical artifacts evaluated in the thesis live in two separate repositories:

- [ctrdac-analysis](https://github.com/lukas2510/ctrdac-analysis) - the test applications (Siemens Industrial Edge example app variants) and the OPA/Rego policies that detect their security violations, plus the script that wires up containerd, OPA, and ctrdac.
- [ctrdac-evaluation](https://github.com/lukas2510/ctrdac-evaluation) - the evaluation infrastructure (Terraform/Ansible on AWS), the `ctrdac` binary, a reference admission webhook, and captured example payloads.

```
                 bachelor-thesis  (this repo: thesis sources + PDF)
                         |
       describes and evaluates the setup built by
                         |
        +----------------+-----------------+
        |                                  |
  ctrdac-evaluation                  ctrdac-analysis
  (infrastructure, ctrdac binary,    (test apps + OPA policies
   webhook, example payloads)         exercised on that infra)
```

The measurements reported in the thesis (Chapter 5, *Evaluation*) were produced by running the `ctrdac-analysis` policies and test applications on the environment provisioned by `ctrdac-evaluation`.

## Background

Kubernetes can enforce security policies on workloads before they start through *admission control* (validating webhooks).
Plain Docker / containerd, as used on Industrial Edge devices, has no equivalent mechanism.
`ctrdac` (Container Runtime Docker Admission Controller, an open-source tool by Google) closes this gap: it sits as a proxy between `dockerd` and `containerd`, translates each container specification into a Kubernetes `AdmissionReview`, and forwards it to an admission controller (here: OPA).
Only if the admission controller allows the request does the container start.

## Building the thesis

The document is built from `main.tex` with `pdflatex` and `biber`.

```bash
# Using the provided Makefile (requires latexmk); output goes to build/
make

# Or directly
latexmk -pdf main.tex
```

In Visual Studio Code, the [LaTeX Workshop](https://marketplace.visualstudio.com/items?itemName=James-Yu.latex-workshop) extension compiles the thesis on save without further configuration.

## Repository structure

- `main.tex` - Master document and thesis metadata (title, author, dates).
- `settings.tex` - Package configuration and citation style.
- `chapters/` - Thesis chapters (introduction, terms and definitions, related work, approach, evaluation, future work, conclusion, appendix).
- `pages/` - Front matter (title, cover, abstract, acknowledgments, disclaimer).
- `figures/`, `logos/` - Graphics used in the document.
- `bibliography.bib` - References.
- `build/` - Compiled output, including [`build/main.pdf`](build/main.pdf).

## License and attribution

The thesis text, figures, and results are the author's own work, produced as part of the Bachelor's thesis noted above.

The LaTeX scaffolding is derived from the [TUM thesis template](https://github.com/TUM-Dev/tum-thesis-latex) by Florian Walch and contributors, licensed under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/).
See [`TEMPLATE.md`](TEMPLATE.md) for the original template README and license terms.
The license applies only to the template; there are no restrictions on the contents of the thesis itself.
