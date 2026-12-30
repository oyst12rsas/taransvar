"""Run from the repository root as an unprivileged user."""
from pathlib import Path
import subprocess
import sys

patterns = {
    "*_test.pl": "perl",
    "*_test.php": "php",
    "*_ajax.php": "php",
    "*_test.py": "python3",
    "*_test.sh": "bash",
    "*_netns.sh": "bash",
    "*.cjs": "node",
}


def run(path, interpreter):
    print(f"\nRunning {path}", flush=True)
    try:
        subprocess.run([interpreter, path], check=True)
        # Some unittest modules define cases but have no script entry point.
        if interpreter == "python3":
            source = path.read_text()
            if "unittest.TestCase" in source and "unittest.main(" not in source:
                subprocess.run(["python3", "-m", "unittest", "discover",
                                "-s", "tests", "-p", path.name], check=True)
    except (OSError, subprocess.CalledProcessError) as error:
        print(error, flush=True)
        return "failed"
    return "passed"


def main():
    tests = {path: command for pattern, command in patterns.items()
             for path in Path("tests").glob(pattern) if path.is_file()}
    if not tests:
        sys.exit("No tests discovered")
    skips = {}
    for line in Path("tests/ci-skip.txt").read_text().splitlines():
        name, _, reason = line.partition("#")
        if not name.strip():
            continue
        path = Path(name.strip())
        if path not in tests or not reason.strip():
            sys.exit(f"Unknown test or missing skip reason: {line}")
        skips[path] = reason.strip()

    results = {}
    for path, command in sorted(tests.items()):
        results[path] = "skipped" if path in skips else run(path, command)

    print("\nTest summary")
    for path, status in results.items():
        reason = f" ({skips[path]})" if path in skips else ""
        print(f"{status:7} {path}{reason}")
    statuses = list(results.values())
    print(", ".join(f"{statuses.count(s)} {s}" for s in ("passed", "failed", "skipped")))
    return int("failed" in statuses)


if __name__ == "__main__":
    sys.exit(main())
