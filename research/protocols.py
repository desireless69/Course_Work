"""Ship saved benchmark data with the panel, also for the LAN viewer."""
import json
from pathlib import Path


def results_script():
    folder = Path(__file__).resolve().parent
    data = {}
    for key in ("compact", "indexed", "measurements"):
        try:
            report = json.loads((folder / (key + ".json")).read_text(encoding="utf-8"))
            data[key] = json.dumps(report, allow_nan=False, separators=(",", ":"))
        except (OSError, ValueError):
            continue  # The client can retry this mode via its API endpoint.
    return ("const savedProtocols = " + json.dumps(data) + ";\n"
            + (folder / "results.js").read_text(encoding="utf-8"))
