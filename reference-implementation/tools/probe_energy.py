#!/usr/bin/env python3
from __future__ import annotations

import json
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path


def read_number(path: Path) -> float | None:
    try:
        return float(path.read_text().strip())
    except (OSError, ValueError):
        return None


def main() -> int:
    evidence: dict[str, object] = {
        "attempted_at": datetime.now(timezone.utc).isoformat(),
        "status": "ENERGY_UNAVAILABLE",
        "incremental_energy_j": None,
        "sources_checked": [],
        "limitations": [],
    }

    rapl_roots = list(Path("/sys/class/powercap").glob("intel-rapl*")) if Path("/sys/class/powercap").exists() else []
    rapl = []
    for root in rapl_roots:
        for energy_file in root.rglob("energy_uj"):
            value = read_number(energy_file)
            if value is not None:
                rapl.append({"path": str(energy_file), "energy_uj": value})
    evidence["sources_checked"].append({"type": "INTEL_RAPL", "available": bool(rapl), "counters": rapl})  # type: ignore[index]
    if rapl:
        evidence.update({"status": "ENERGY_DIRECT_COUNTER_AVAILABLE", "raw_counters": rapl})

    nvidia_smi = shutil.which("nvidia-smi")
    gpu_result = None
    if nvidia_smi:
        completed = subprocess.run(
            [nvidia_smi, "--query-gpu=uuid,power.draw", "--format=csv,noheader,nounits"],
            text=True,
            capture_output=True,
            timeout=10,
        )
        gpu_result = {"returncode": completed.returncode, "stdout": completed.stdout.strip(), "stderr": completed.stderr.strip()}
    evidence["sources_checked"].append({"type": "NVIDIA_POWER_TELEMETRY", "available": bool(gpu_result and gpu_result["returncode"] == 0), "result": gpu_result})  # type: ignore[index]
    if evidence["status"] == "ENERGY_UNAVAILABLE" and gpu_result and gpu_result["returncode"] == 0:
        evidence["status"] = "ENERGY_VENDOR_TELEMETRY_AVAILABLE"

    hwmon = []
    for power_file in Path("/sys/class/hwmon").glob("hwmon*/power*_input") if Path("/sys/class/hwmon").exists() else []:
        value = read_number(power_file)
        if value is not None:
            hwmon.append({"path": str(power_file), "power_uw": value})
    evidence["sources_checked"].append({"type": "HWMON_POWER", "available": bool(hwmon), "sensors": hwmon})  # type: ignore[index]
    if evidence["status"] == "ENERGY_UNAVAILABLE" and hwmon:
        evidence["status"] = "ENERGY_VENDOR_TELEMETRY_AVAILABLE"

    if evidence["status"] == "ENERGY_UNAVAILABLE":
        evidence["limitations"].append("No direct or vendor energy counter was accessible in this execution environment.")  # type: ignore[index]
        evidence["limitations"].append("CPU time, utilization, TDP and billing data are not substituted for Joules.")  # type: ignore[index]

    output = Path("evidence/energy_probe.json")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(evidence, indent=2) + "\n")
    print(json.dumps(evidence, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
