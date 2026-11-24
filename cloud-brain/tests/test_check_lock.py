import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("check_lock", ROOT / "scripts" / "check_lock.py")
assert spec and spec.loader
check_lock = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check_lock)


def _folder(tmp_path: Path, deps: str, lock: str) -> Path:
    (tmp_path / "pyproject.toml").write_text(f"[project]\nname='x'\ndependencies={deps}\n")
    (tmp_path / "requirements.txt").write_text(lock)
    return tmp_path


def test_repo_lockfiles_match() -> None:
    for f in ("cloud-brain", "guard-post"):
        assert check_lock.check(ROOT / f) == []


def test_ok_with_name_normalisation(tmp_path: Path) -> None:
    lock = (
        "foo-bar==1.0 \\\n    --hash=sha256:aa\n    # via x\n"
        "psycopg==3 \\\n    --hash=sha256:bb\n"
    )
    f = _folder(tmp_path, "['Foo_Bar>=1', 'psycopg[binary]']", lock)
    assert check_lock.check(f) == []


def test_missing_unpinned_and_unhashed(tmp_path: Path) -> None:
    f = _folder(tmp_path, "['a', 'b', 'c']", "a==1\nb>=2 \\\n    --hash=sha256:bb\n")
    errs = check_lock.check(f)
    assert len(errs) == 3 and "no --hash" in errs[0] and "b not pinned" in errs[1]
