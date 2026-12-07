# Building report.pdf

The PDF is generated from `report/report.md` with Pandoc and XeLaTeX.

Put `report-template.tex` and `report-filter.lua` in `report/build/`, then run this from `report/`:

```bash
pandoc report.md --from markdown+autolink_bare_uris \
  --lua-filter build/report-filter.lua \
  --template build/report-template.tex \
  --pdf-engine=xelatex -o report.pdf
```

You need:

- Pandoc 3.x
- TeX Live with XeLaTeX (TeX Gyre Pagella ships with it)
- Fira Sans and DejaVu Sans Mono installed as system fonts. If they are missing, the template falls back to TeX Gyre Heros and TeX Gyre Cursor.

Notes on the source:

- Tables use pipe syntax. The number of dashes in each column of the separator row sets that column's relative width.
- Everything after the `# References` heading is typeset as a hanging-indent reference list.
- The current text fills exactly 6 pages, so check the page count after any edit.
