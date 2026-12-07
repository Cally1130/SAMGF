# Central Role Governance Framework (CRGF)

This repository has two separate parts:

| Folder | What it is | Depends on |
|---|---|---|
| [`framework/`](framework/README.md) | The framework: the installable `crgf` package (Years 1-2 deliverables A1-D1), its tests, specifications, CI templates and recorded test results | Python standard library only |
| [`showcase/`](showcase/README.md) | A demonstration that applies the framework to a **synthetic dental clinic** and measures each Years 1-2 target before and after adoption, with a PDF report | the `crgf` package, and reportlab for the PDF |

The framework does not import, reference or depend on the showcase. The showcase uses only the framework's public
package, the way an adopting organization would

## Quick start

```bash
python3 -m venv .venv && source .venv/bin/activate
python -m pip install -e framework -e showcase

# framework
cd framework && python -m unittest discover -s tests -v && python scripts/record_test_results.py && cd ..

# showcase -> showcase/output/Years1-2_Showcase_Report.pdf
crgf-showcase --out showcase/output
```

## License
MIT. See [LICENSE](LICENSE).
