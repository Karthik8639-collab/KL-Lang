"""Verify emitted WebAssembly guard executes cleanly in Node.js V8."""

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

JS_CHECK = """import fs from "node:fs";

const buf = fs.readFileSync(process.argv[2]);
const { instance } = await WebAssembly.instantiate(buf);
const ok = instance.exports.validate_guard(0.5);
const fail = instance.exports.validate_guard(0.95);
console.log({ ok, fail });
if (ok !== 1 || fail !== 0) {
  process.exit(1);
}
"""


def main() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    example_kl = repo_root / "examples" / "01_ai_guard.kl"

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        src = tmp_dir / "01_ai_guard.kl"
        shutil.copyfile(example_kl, src)

        subprocess.run(
            [sys.executable, "-m", "kl", "build", str(src)],
            cwd=repo_root,
            check=True,
        )

        js_path = tmp_dir / "check.mjs"
        js_path.write_text(JS_CHECK, encoding="utf-8")
        wasm_path = tmp_dir / "01_ai_guard.wasm"

        subprocess.run(
            ["node", str(js_path), str(wasm_path)],
            check=True,
        )


if __name__ == "__main__":
    main()
