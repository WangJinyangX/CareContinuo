"""Remove only the unused, superseded pip payload from the pinned base.

No execution of pip, no changes to developer environments. The later exact
layer evidence proves actual absence, including the ensurepip bootstrap wheel.
"""
import importlib.metadata
import importlib.util
from pathlib import Path
import shutil
import sys
import sysconfig

SITE=Path("/usr/local/lib/python3.13/site-packages")
BIN=Path("/usr/local/bin")
BOOT=Path("/usr/local/lib/python3.13/ensurepip/_bundled")
if sys.platform!="linux" or sys.version_info[:2]!=(3,13) or Path(sysconfig.get_paths()["purelib"])!=SITE:
    raise ValueError("Only pinned official Python base installation is supported")
if importlib.metadata.version("pip")!="26.2.2":
    raise ValueError("Review changed original bundled pip version")
libs=[SITE/"pip", SITE/"pip-26.2.2.dist-info"]
if any(not p.is_dir() or p.is_symlink() for p in libs):raise ValueError("Original pip package directories differ")
for p in libs:shutil.rmtree(p)
for p in [BIN/"pip",BIN/"pip3",BIN/"pip3.13",*BOOT.glob("pip-*.whl")]:
    if p.exists():
        if not p.is_file() or p.is_symlink():raise ValueError("Unexpected bootstrap pip file type")
        p.unlink()
if importlib.util.find_spec("pip") is not None or list(SITE.glob("pip-*.dist-info")) or list(BOOT.glob("pip-*.whl")) or any((BIN/x).exists() for x in ("pip","pip3","pip3.13")):
    raise ValueError("Original bundled pip material remains")
print("Unused exact base pip payload removed without importing or executing pip",flush=True)
