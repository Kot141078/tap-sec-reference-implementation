from tapsec.fixtures import FixtureRunner


def test_safe_fixture_suite_passes(repo_root):
    results = FixtureRunner(repo_root / "schemas").run_directory(repo_root / "fixtures" / "safe")
    assert len(results) >= 18
    assert all(result.passed for result in results), [result.model_dump(mode="json") for result in results if not result.passed]


def test_intentionally_unsafe_expectations_fail(repo_root):
    results = FixtureRunner(repo_root / "schemas").run_directory(repo_root / "fixtures" / "unsafe")
    assert len(results) >= 3
    assert all(not result.passed for result in results)
