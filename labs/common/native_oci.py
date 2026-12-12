"""Native Linux build provenance and runtime inputs shared by OCI labs."""
import hashlib
from pathlib import Path
import re
import shutil
import socket
from subprocess import check_output


def sha256(path):
    with path.open("rb") as source:
        digest = hashlib.sha256()
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
        return digest.hexdigest()


def source_receipt(repo):
    git = ["git", "-c", f"safe.directory={repo}", "-C", repo]
    head = check_output([*git, "rev-parse", "HEAD"], text=True).strip()
    listing = check_output([
        *git, "ls-files", "-z", "--cached", "--others", "--exclude-standard",
        "--", "CMakeLists.txt", "src",
    ], text=True)
    files = sorted({name for name in listing.split("\0") if name and (repo / name).is_file()})
    digest = hashlib.sha256()
    for name in files:
        digest.update((name + "\0" + sha256(repo / name) + "\n").encode())
    return {"head": head, "source_files": len(files), "source_tree_sha256": digest.hexdigest()}


def stage_libraries(binary, target):
    target.mkdir()
    dependencies = check_output(["ldd", binary], text=True)
    if "not found" in dependencies:
        raise RuntimeError(f"Unresolved dependencies for {binary}")
    for line in dependencies.splitlines():
        linked = re.match(r"\s*(\S+) => (/\S+) \(", line)
        loader = re.match(r"\s*(/\S+) \(", line)
        if linked:
            shutil.copyfile(linked[2], target / linked[1])
        elif loader:
            shutil.copyfile(loader[1], target / Path(loader[1]).name)
    interpreter = target / "ld-linux-x86-64.so.2"
    if not interpreter.is_file():
        raise RuntimeError("The lab requires a dynamically linked Linux x86_64 Altprobe binary")
    interpreter.chmod(0o755)


def ports():
    with socket.socket() as http, socket.socket() as transport:
        http.bind(("127.0.0.1", 0))
        transport.bind(("127.0.0.1", 0))
        return http.getsockname()[1], transport.getsockname()[1]
