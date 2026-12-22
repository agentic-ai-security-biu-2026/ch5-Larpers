# Magen-7 demo slides

`index.html` is the editable source: one self-contained file (inline CSS, no external fonts or CDNs), 16:9 pages of 1280x720 px, one slide per PDF page.

## Render the PDF

Microsoft Edge or Chrome, headless (run from the repo root; use a throwaway `--user-data-dir`):

```powershell
$html = (Resolve-Path docs/slides/index.html).Path -replace '\\','/' -replace ' ','%20'
& "C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe" --headless=new --disable-gpu --no-pdf-header-footer `
  --user-data-dir="$env:TEMP\slides-prof" --print-to-pdf="Magen-7-slides.pdf" "file:///$html"
```

Expected: 14 pages, 960 x 540 pt.

## Updating results

- The attack matrices are filled from the data block at the top of `index.html` (`MOCK_MATRIX`, `REAL_MATRIX`). Each row is `[id, name, "off on only1 ... only7"]`.
- Placeholders are dashed red boxes (class `todo`); none are left. To find new ones: `grep -n "class=\"todo" docs/slides/index.html`.
- `MOCK_PENDING_COL` marks one matrix column with a dashed outline while its results are pending; `-1` means none.
