import json

from tapsec.kernel.release import ReviewReleaseAdmissionGate
from tapsec.kernel.time import TrustedTimeInterface
from tapsec.kernel.witness import WitnessSequencer
from tapsec.release_evidence import build_release_evidence


def test_release_evidence_binds_current_files(repo_root, tmp_path):
    # Write outside the repository so the result does not recursively include itself.
    output = tmp_path / "release_evidence.json"
    evidence = build_release_evidence(repo_root, output)
    assert evidence["release_id"] == (repo_root / "RELEASE_ID").read_text(encoding="utf-8").strip()
    assert evidence["checker_sources"]
    assert evidence["inputs"]
    gate = ReviewReleaseAdmissionGate(WitnessSequencer(TrustedTimeInterface()))
    assert gate.verify_current_results(repo_root, evidence)
