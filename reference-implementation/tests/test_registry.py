from tapsec.registry import RegistryCatalog


def test_m3_registries_cross_validate(repo_root):
    report = RegistryCatalog(repo_root / "registry").validate()
    assert report.status == "PASS"
    assert report.threats == 80
    assert report.controls == 59
    assert report.invariants == 75
    assert report.fixtures == 152
    assert report.trusted_components == 9
