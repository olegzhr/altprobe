#!/usr/bin/env python3
"""Cache pinned Linux binaries for the OpenShell Claude lab. Runs on Windows or Linux."""
import base64
import hashlib
import shutil
import tarfile
from pathlib import Path
from urllib.request import urlopen


CACHE = Path(__file__).resolve().parents[2] / ".local" / "lab-prempti" / "downloads"
PREMPTI = "prempti-0.2.1-linux-x86_64.tar.gz"
PREMPTI_SHA256 = "6f3b3cb37b791d74cf0ae99ee4cedcda388f185f2bb1a95a790889bec77e40fa"
CLAUDE = "claude-code-linux-x64-2.1.316.tgz"
CLAUDE_SHA512 = base64.b64decode(
    "RQDM6N285IjNKcmlPRriayNzpTkEJreAw5/vBU+V0R3qljkQ5z6/pSbzcVUAXvasoOlvub0RIma3NWvSuZA8Cg=="
).hex()


def digest(path, algorithm):
    checksum = hashlib.new(algorithm)
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            checksum.update(chunk)
    return checksum.hexdigest()


def download(name, url, algorithm, expected):
    path = CACHE / name
    if path.is_file() and digest(path, algorithm) == expected:
        return path
    partial = path.with_suffix(path.suffix + ".part")
    try:
        with urlopen(url, timeout=60) as response, partial.open("wb") as target:
            shutil.copyfileobj(response, target)
        if digest(partial, algorithm) != expected:
            raise RuntimeError(f"Checksum mismatch: {name}")
        partial.replace(path)
    finally:
        partial.unlink(missing_ok=True)
    return path


def main():
    CACHE.mkdir(parents=True, exist_ok=True)
    download(PREMPTI, f"https://github.com/falcosecurity/prempti/releases/download/v0.2.1/{PREMPTI}",
             "sha256", PREMPTI_SHA256)
    archive = download(CLAUDE, f"https://registry.npmjs.org/@anthropic-ai/claude-code-linux-x64/-/{CLAUDE}",
                       "sha512", CLAUDE_SHA512)
    binary = CACHE / "claude"
    partial = CACHE / "claude.part"
    with tarfile.open(archive, "r:gz") as package:
        member = package.getmember("package/claude")
        if not member.isfile():
            raise RuntimeError("The official Claude archive has no Linux executable")
        try:
            with package.extractfile(member) as source, partial.open("wb") as target:
                shutil.copyfileobj(source, target)
            partial.chmod(0o755)
            partial.replace(binary)
        finally:
            partial.unlink(missing_ok=True)
    (CACHE / "claude.sha256").write_text(digest(binary, "sha256") + "\n", encoding="ascii")
    print(f"Verified artifacts: {CACHE}")


if __name__ == "__main__":
    main()
