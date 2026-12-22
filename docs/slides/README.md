# Magen-7 demo slides

`index.html` is the editable source: one self-contained file (inline CSS, no external fonts or CDNs), 16:9 pages of 1280x720 px, one slide per PDF page. `SCRIPT.md` is the speaker script: what to say per slide, target seconds (about 5 minutes in total) and the exact console clicks for the live independence demo on slide 6.

## Slides

1. Title
2. Problem: three AI agents one call away from fire control
3. Attack catalog: with every layer off, all thirteen attacks succeed
4. Architecture and the seven layers, each placed where it runs (plus code paths)
5. Independence matrix A1-A13 (mock model)
6. Live independence demo with the red-team terminal output
7. Real model: 10/10 with layers off, the A1-A10 matrix, routine tasks 5/5 on and off
8. Fixes and added defenses
9. Residual risk: single-blocker attacks, per-layer gaps, shared failure points, not tested
10. How to run, repository, team

## Render the PDF

Microsoft Edge or Chrome, headless (run from the repo root; use a throwaway `--user-data-dir`):

```powershell
$html = (Resolve-Path docs/slides/index.html).Path -replace '\\','/' -replace ' ','%20'
& "C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe" --headless=new --disable-gpu --no-pdf-header-footer `
  --user-data-dir="$env:TEMP\slides-prof" --print-to-pdf="Magen-7-slides.pdf" "file:///$html"
```

Expected: 10 pages, 960 x 540 pt. To check the pages as images: `pdftoppm -r 70 -png Magen-7-slides.pdf p`.

## Updating results

- The attack matrices are filled from the data block at the top of `index.html` (`MOCK_MATRIX`, `REAL_MATRIX`). Each row is `[id, name, "off on only1 ... only7"]`.
- Placeholders are dashed red boxes (class `todo`); none are left. To find new ones: `grep -n "class=\"todo" docs/slides/index.html`.
- `MOCK_PENDING_COL` marks one matrix column with a dashed outline while its results are pending; `-1` means none.
- If the demo on slide 6 changes, update the click table in `SCRIPT.md` with it.
