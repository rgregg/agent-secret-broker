"""The `asb` the tests run: the Rust CLI (crates/asb-cli), as a subprocess.

    from asb_cli import CLI            # an absolute path; run it as [CLI, *args]

`ASB_CLI` in the environment names a binary to use as is (tests/run_tests.py builds once and sets it for its
workers; CI does the same). Without it, the first import runs `cargo build --locked -p asb-cli` (a no-op when the
debug binary is up to date) so a plain `python -m unittest` never tests a stale build, and sets `ASB_CLI` so the
processes it starts reuse the result.
"""
import os
import subprocess

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def build(release=False):
    """Build the Rust `asb` and return its path. Raises when cargo fails."""
    cmd = ["cargo", "build", "--quiet", "--locked", "-p", "asb-cli"] + (["--release"] if release else [])
    subprocess.run(cmd, cwd=ROOT, check=True)
    target = os.path.join(ROOT, os.environ.get("CARGO_TARGET_DIR") or "target")     # cargo resolves it from ROOT
    return os.path.abspath(os.path.join(target, "release" if release else "debug", "asb"))


def _path():
    given = os.environ.get("ASB_CLI")
    path = os.path.abspath(given) if given else build()
    if not (os.path.isfile(path) and os.access(path, os.X_OK)):
        raise FileNotFoundError(f"ASB_CLI={given!r}: no executable there" if given else f"cargo built no {path}")
    os.environ["ASB_CLI"] = path            # absolute, so workers started in another directory find it too
    return path


CLI = _path()
