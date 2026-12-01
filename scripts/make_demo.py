"""Capture real unitcheck runs on the example units."""
import os, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

def main():
    env = dict(os.environ, UNITCHECK_FORCE_COLOR="1")
    def run(*argv):
        out = subprocess.run([sys.executable, os.path.join(ROOT, "unitcheck.py")] + list(argv),
                             env=env, capture_output=True, text=True, cwd=ROOT)
        return out.stdout + (out.stderr or "")
    open(os.path.join(ROOT, "docs", "broken.txt"), "w").write(run("examples/api.service"))
    open(os.path.join(ROOT, "docs", "hardened.txt"), "w").write(run("examples/hardened.service"))
    print("captured")

if __name__ == "__main__":
    main()
