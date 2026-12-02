"""Regression checks for the byte-oriented CAVP response reader."""

import hashlib
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory


def main():
    binary = Path(__file__).resolve().parent / "bin" / "cavp_runner"
    digest = hashlib.shake_128(b"abc").hexdigest(16)
    record = f"COUNT = 0\nOutputlen = 128\nMsg = 616263\nOutput = {digest}\n"
    valid = "[Input Length = 24]\n" + record
    cases = [
        ("variable output", valid, True),
        ("empty file", "", False),
        ("incomplete final record", valid + "COUNT = 1\nMsg = 616263\n", False),
        ("missing output length", valid.replace("Outputlen = 128\n", ""), False),
        ("wrong output length", valid.replace("Outputlen = 128", "Outputlen = 136"), False),
        ("wrong input length", valid.replace("Length = 24", "Length = 16"), False),
        ("odd hex length", valid.replace(digest, digest + "a"), False),
        ("incorrect output", valid.replace(digest, "00" * 16), False),
    ]
    with TemporaryDirectory() as directory:
        vector = Path(directory) / "sample.rsp"
        for name, content, success in cases:
            vector.write_bytes(content.replace("\n", "\r\n").encode("ascii"))
            result = subprocess.run([binary, "shake128", vector], capture_output=True, text=True)
            if (result.returncode == 0) != success or (success and "pass= 1 fail= 0" not in result.stdout):
                raise SystemExit(f"{name}: unexpected result\n{result.stdout}{result.stderr}")
    print(f"{len(cases)} response-reader checks passed")


if __name__ == "__main__":
    main()
