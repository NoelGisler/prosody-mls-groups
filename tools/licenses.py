"""Prints the license texts of all crates that are compiled into the library."""
import json, pathlib, subprocess

root = pathlib.Path(__file__).resolve().parent.parent / "native"
meta = json.loads(subprocess.check_output(
    ["cargo", "metadata", "--locked", "--format-version", "1", "--filter-platform", "x86_64-unknown-linux-gnu"], cwd=root))
print("xmpp_mls.so contains the following Rust crates.\n")
for package in sorted(meta["packages"], key=lambda p: (p["name"], p["version"])):
    if package["source"] is None:
        continue
    print("=" * 78 + f"\n{package['name']} {package['version']}\nLicense: {package['license']}\nSource: {package['repository']}\n")
    folder = pathlib.Path(package["manifest_path"]).parent
    for file in sorted(folder.iterdir()):
        if file.is_file() and file.name.upper().startswith(("LICENSE", "LICENCE", "COPYING", "NOTICE", "COPYRIGHT")):
            print(f"--- {file.name}\n{file.read_text(errors='replace').strip()}\n")
