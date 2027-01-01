"""Remove only the unused, superseded pip payload from the pinned base.

No execution of pip, no changes to developer environments. The later exact
layer evidence proves actual absence, including the ensurepip bootstrap wheel.
"""
import importlib.metadata
import importlib.util
import importlib
import os
from pathlib import Path
import shutil
import sys
import sysconfig

SITE=Path("/usr/local/lib/python3.13/site-packages")
BIN=Path("/usr/local/bin")
BOOT=Path("/usr/local/lib/python3.13/ensurepip/_bundled")
# Actual pinned official final layer sha256:17af2db0edc9c7ff966b9f7e8424caed1203bc5cec5e3c061f3516ef5b8d9ece
# contains only this pip alias, relative to /usr/local/bin. Do not generalize
# the permission to follow paths or to delete other symlink targets.
PIP_ALIAS={"pip":"pip3"}

def validate_alias(name,target):
    if PIP_ALIAS.get(name)!=target:raise ValueError("Unexpected pinned Python pip alias")


def main():
    if sys.platform!="linux" or sys.version_info[:2]!=(3,13) or Path(sysconfig.get_paths()["purelib"])!=SITE:
        raise ValueError("Only pinned official Python base installation is supported")
    if importlib.metadata.version("pip")!="26.2.2":
        raise ValueError("Review changed original bundled pip version")
    libs=[SITE/"pip",SITE/"pip-26.2.2.dist-info"]
    if any(not p.is_dir() or p.is_symlink() for p in libs):raise ValueError("Original pip package directories differ")
    # Verify the known exact alias before any change. Only unlink the entry;
    # following the link is neither needed nor permitted.
    alias=BIN/"pip"
    if not alias.is_symlink():raise ValueError("Official pip alias absent from pinned base")
    validate_alias(alias.name,os.readlink(alias))
    regular=[BIN/"pip3",BIN/"pip3.13",*BOOT.glob("pip-*.whl")]
    for p in regular:
        if os.path.lexists(p) and (p.is_symlink() or not p.is_file()):raise ValueError("Unexpected original bootstrap pip file type: "+p.name)
    alias.unlink()
    for p in libs:shutil.rmtree(p)
    for p in regular:
        if os.path.lexists(p):p.unlink()
    importlib.invalidate_caches()
    if importlib.util.find_spec("pip") is not None or list(SITE.glob("pip-*.dist-info")) or list(BOOT.glob("pip-*.whl")) or any(os.path.lexists(BIN/x) for x in ("pip","pip3","pip3.13")):
        raise ValueError("Original bundled pip material remains")
    print("Removed official pip alias pip -> pip3 without following it; complete unused base pip payload removed without importing or executing pip",flush=True)


if __name__=="__main__":main()
