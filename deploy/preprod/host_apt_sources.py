"""Validate fixed hosted Ubuntu sources; create a private HTTPS-only equivalent.
No network, APT changes, or trust configuration edits in this parser.
"""
from pathlib import Path
import argparse
import hashlib
import json
import re
from urllib.parse import urlsplit

KEY = "/usr/share/keyrings/ubuntu-archive-keyring.gpg"
MIRROR_FILE = "mirror+file:/etc/apt/apt-mirrors.txt"
HOSTS = {"archive.ubuntu.com", "security.ubuntu.com", "azure.archive.ubuntu.com",
         "us-east-2.ec2.archive.ubuntu.com", "us-west-2.ec2.archive.ubuntu.com"}
# The new exact west-2 name was observed in the actual authenticated hosted
# runner mirror file. This is not a wildcard: only the existing canonical
# signed HTTPS archive/security endpoints are selected for maintenance.
SUITES = {"resolute", "resolute-updates", "resolute-backports", "resolute-security"}
COMPONENTS = {"main", "universe", "restricted", "multiverse"}
FIELDS = {"Types", "URIs", "Suites", "Components", "Signed-By", "Architectures", "Enabled"}
EVIDENCE_FILES = ("ubuntu.sources", "apt-mirrors.txt", "selected.sources",
                  "source-provenance.json", "archive-keyring.sha256", "status.json",
                  "before.tsv", "update.log", "policy.txt", "simulation.txt",
                  "install.log", "after.tsv")


def validate_uri(value):
    p = urlsplit(value)
    if (p.scheme not in {"http", "https"} or p.hostname not in HOSTS
            or p.username is not None or p.password is not None or p.port is not None
            or p.query or p.fragment or p.path not in {"/ubuntu", "/ubuntu/"}):
        raise ValueError("nonofficial Ubuntu source URI")


def mirror_list(text):
    result = []
    for line in text.splitlines():
        parts = line.split()
        if not parts or parts[0].startswith("#"):
            continue
        if len(parts) not in (1, 2) or (len(parts) == 2 and not re.fullmatch(r"priority:[1-9][0-9]*", parts[1])):
            raise ValueError("invalid official runner mirror-list entry")
        validate_uri(parts[0])
        result.append(parts[0])
    if not result or len(result) != len(set(result)):
        raise ValueError("invalid empty or duplicate runner mirror list")
    return result


def parse_stanzas(text):
    out, row = [], {}
    for line in [*text.splitlines(), ""]:
        if not line.strip():
            if row:
                out.append(row)
                row = {}
            continue
        if line.lstrip().startswith("#"):
            continue
        name, sep, value = line.partition(":")
        if not sep or name not in FIELDS or name in row or not value.strip():
            raise ValueError("unsupported or duplicate Ubuntu source field")
        row[name] = value.strip()
    if not out:
        raise ValueError("missing official Ubuntu source stanzas")
    return out


def prepare_sources(text, mirrors=None):
    output, observed, original = [], set(), parse_stanzas(text)
    needs_mirrors = any(MIRROR_FILE in r.get("URIs", "").split() for r in original)
    mirror_uris = mirror_list(mirrors) if mirrors is not None else []
    if needs_mirrors and not mirror_uris:
        raise ValueError("missing fixed runner mirror list")
    for row in original:
        if row.get("Signed-By") != KEY or row.get("Enabled", "yes") != "yes":
            raise ValueError("source does not use the official Ubuntu archive key")
        uris = row.get("URIs", "").split()
        types = row.get("Types", "").split()
        suites = row.get("Suites", "").split()
        components = row.get("Components", "").split()
        if not uris or not types or not suites or not components:
            raise ValueError("incomplete source stanza")
        if set(types) - {"deb", "deb-src"} or "deb" not in types:
            raise ValueError("unexpected source type")
        if set(suites) - SUITES or set(components) - COMPONENTS:
            raise ValueError("unexpected Ubuntu suite or component")
        if len(set(suites)) != len(suites) or observed.intersection(suites):
            raise ValueError("duplicated Ubuntu suite")
        if "Architectures" in row:
            arch = row["Architectures"].split()
            if "amd64" not in arch or set(arch) - {"amd64", "i386"}:
                raise ValueError("unexpected hosted Ubuntu architecture")
        for uri in uris:
            if uri != MIRROR_FILE:
                validate_uri(uri)
        observed.update(suites)
        # Preserve the original types, suites, components, and architectures.
        # Select only direct official HTTPS archive endpoints for this private
        # APT operation, without rewriting either original runner file.
        for security in (False, True):
            selected = [x for x in suites if (x == "resolute-security") == security]
            if not selected:
                continue
            fields = row.copy()
            fields["URIs"] = "https://security.ubuntu.com/ubuntu/" if security else "https://archive.ubuntu.com/ubuntu/"
            fields["Suites"] = " ".join(selected)
            output.append("\n".join(f"{k}: {v}" for k, v in fields.items()))
    if not {"resolute", "resolute-updates", "resolute-security"} <= observed:
        raise ValueError("official base, updates, and security suites required")
    return "\n\n".join(output)+"\n", {"mirrorIndirection": needs_mirrors,
            "validatedMirrorCount": len(mirror_uris), "suites": sorted(observed)}


def policy_candidate(text):
    """Accept only the same single candidate from complete actual package policy.

    Parse the preserved output of one successful apt-cache command, not an
    early-exiting pipeline that can fail apt-cache under shell pipefail.
    """
    version = re.compile(r"(?:[0-9]+:)?[0-9][A-Za-z0-9.+~\-]*")
    rows, current = {}, None
    for line in text.splitlines():
        if not line.strip():
            continue
        if not line[0].isspace():
            title = re.fullmatch(r"(libc6|libc-bin):", line)
            if not title or title[1] in rows:
                raise ValueError("unexpected or duplicate APT policy package heading")
            current = title[1]
            rows[current] = {}
            continue
        stripped = line.strip()
        field = re.fullmatch(r"(Installed|Candidate):\s*(\S+)\s*", stripped)
        if stripped.startswith(("Installed:", "Candidate:")):
            if not field or current is None or field[1] in rows[current] or not version.fullmatch(field[2]):
                raise ValueError("invalid or ambiguous APT policy version")
            rows[current][field[1]] = field[2]
    if set(rows) != {"libc6", "libc-bin"} or any(set(row) != {"Installed", "Candidate"} for row in rows.values()):
        raise ValueError("incomplete two-package APT policy")
    if rows["libc6"]["Candidate"] != rows["libc-bin"]["Candidate"]:
        raise ValueError("glibc source-family candidates disagree")
    return rows["libc6"]["Candidate"]


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    parser.add_argument("--policy", action="store_true", help="parse the complete preserved libc6/libc-bin APT policy")
    args = parser.parse_args()
    out = args.evidence.resolve()
    if args.policy:
        policy = out/"policy.txt"
        if policy.is_symlink() or not policy.is_file() or policy.stat().st_size > 1024*1024:
            raise ValueError("missing bounded original APT policy")
        print(policy_candidate(policy.read_text("utf8")))
        return
    original = out/"ubuntu.sources"
    mirrors = out/"apt-mirrors.txt"
    key_hash = out/"archive-keyring.sha256"
    allowed = [original, key_hash] + ([mirrors] if mirrors.exists() else [])
    if any(p.is_symlink() or not p.is_file() or p.stat().st_size > 1024*1024 for p in allowed):
        raise ValueError("missing fixed host source evidence")
    k = key_hash.read_text("ascii").strip()
    if not re.fullmatch(r"[a-f0-9]{64}", k):
        raise ValueError("missing official keyring byte identity")
    text, proof = prepare_sources(original.read_text("utf8"), mirrors.read_text("utf8") if mirrors.exists() else None)
    target = out/"selected.sources"
    with target.open("x", encoding="utf8", newline="\n") as f:
        f.write(text)
    proof.update(originalSourceSHA256=sha(original), mirrorListSHA256=sha(mirrors) if mirrors.exists() else None,
                 selectedSourceSHA256=sha(target), archiveKeyringSHA256=k)
    with (out/"source-provenance.json").open("x", encoding="utf8") as f:
        json.dump(proof, f, indent=2)


if __name__ == "__main__":
    main()
