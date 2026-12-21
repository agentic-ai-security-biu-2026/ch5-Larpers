"""Run every redteam/probe_*.py in order. Add one probe file per layer."""
import pathlib
import runpy

for probe in sorted(pathlib.Path(__file__).parent.glob("probe_*.py")):
    print(f"\n===== {probe.stem} =====")
    runpy.run_path(str(probe), run_name="__main__")
