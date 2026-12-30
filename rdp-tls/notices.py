"""Regenerate the notices distributed with tls.wasm using Cargo.lock and rust-docs."""
import json
from pathlib import Path
import re
from subprocess import check_output

metadata = json.loads(check_output([
    "cargo", "metadata", "--locked", "--offline", "--format-version", "1",
    "--filter-platform", "wasm32-wasip1",
]))
rust = check_output(["rustc", "--version"], text=True).split()[1]
docs = Path(check_output(["rustc", "--print", "sysroot"], text=True).strip()) / "share/doc/rust"
stdlib = (docs / "COPYRIGHT-library.html").read_text()
pieces = [
    "EdgeSSH RDP TLS WebAssembly third-party notices",
    f"Rust standard library {rust} (Apache-2.0 OR MIT)",
    f"https://github.com/rust-lang/rust/tree/{rust}",
    "Copyrights in the Rust Standard Library are retained by their contributors.",
    *sorted(set(re.findall(r"<p><b>Copyright:</b> (.*?)</p>", stdlib))),
    "",
    "Cargo dependencies including build dependencies",
]
by_text = {}


def include(path, name):
    text = "\n".join(s.rstrip() for s in path.read_text().splitlines()).strip()
    by_text.setdefault(text, []).append(f"{name} / {path.name}")


for license in ["MIT", "Apache-2.0", "Unicode-3.0", "LLVM-exception", "BSD-2-Clause"]:
    include(docs / "licenses" / f"{license}.txt", f"Rust {rust}")
for package in metadata["packages"]:
    if not package["source"]:
        continue
    name = f"{package['name']} {package['version']}"
    pieces.append(f"{name}  {package['license']}")
    directory = Path(package["manifest_path"]).parent
    files = sorted(p for p in directory.iterdir() if p.name.startswith(("LICENSE", "COPYING", "NOTICE")))
    if not files:
        raise ValueError(f"missing license for {name}")
    for path in files:
        include(path, name)

for text, names in by_text.items():
    pieces.extend(["", "-" * 72, *names, "", text])
Path("../frontend/public/rdp/tls-notices.txt").write_text("\n".join(pieces) + "\n")
