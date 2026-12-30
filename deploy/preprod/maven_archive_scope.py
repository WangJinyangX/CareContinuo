"""Bounded read-only inspection of this build's actual Maven archive bytes.

Records are safe hashes, counts and fixed public namespace identities only. No
archive content, private class name, configuration or advisory disposition is
exported. Archive identities are evidence for an independent scope review, not
proof that arbitrary relocated implementations cannot be present.
"""
from collections import Counter
import hashlib
import json
import os
from pathlib import PurePosixPath
import re
import stat
from tempfile import SpooledTemporaryFile
from zipfile import BadZipFile, ZipFile


MAX_ARCHIVE = 192 * 1024 * 1024
MAX_EXPANDED = 1024 * 1024 * 1024
MAX_MEMBERS = 250_000
MAX_DEPTH = 3
HEX = re.compile(r"[a-f0-9]{64}\Z")
ZIP_MAGIC = {b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"}
PUBLIC_TARGETS = {
    "commons-beanutils:commons-beanutils": "org/apache/commons/beanutils/",
    "commons-io:commons-io": "org/apache/commons/io/",
    "org.apache.commons:commons-lang3": "org/apache/commons/lang3/",
    "org.apache.maven.shared:maven-shared-utils": "org/apache/maven/shared/utils/",
    "org.codehaus.plexus:plexus-utils": "org/codehaus/plexus/util/",
    "org.iq80.snappy:snappy": "org/iq80/snappy/",
}
SCHEMA = "actual-maven-archive-scope-v1"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def safe_member(name):
    clean = name.removesuffix("/")
    require(clean and not clean.startswith("/") and "\\" not in clean
            and all(x and x not in (".", "..") for x in clean.split("/"))
            and not any(ord(c) < 32 for c in clean) and len(clean) <= 1024,
            "Unexpected Maven archive member path")
    return clean


def metadata_identity(path):
    match = re.fullmatch(r"(?:[^/]+/)*META-INF/maven/([^/]+)/([^/]+)/(pom\.properties|pom\.xml)", path)
    if not match:
        return None
    group, artifact, kind = match.groups()
    coordinate = group + ":" + artifact
    return kind, coordinate if coordinate in PUBLIC_TARGETS else None


def metadata_version(raw, coordinate):
    # Only a fixed public target's small literal properties are interpreted.
    # Unknown Java properties syntax is not treated as an exact identity.
    values = {}
    text=raw.decode("latin-1").replace("\r\n","\n")
    require("\r" not in text,"Ambiguous Maven embedded metadata line endings")
    for line in text.split("\n"):
        line = line.lstrip(" \t")
        if not line or line.startswith(("#", "!")):
            continue
        # We do not implement or guess Java escaped keys, colon/whitespace
        # delimiters or continued values. Exact metadata is granted only for
        # canonical publisher literals; any alternative syntax stays unresolved.
        match=re.fullmatch(r"(groupId|artifactId|version)=([A-Za-z0-9_.+-]{1,120})",line)
        require(match is not None and match[1] not in values,"Ambiguous Maven embedded metadata syntax")
        values[match[1]]=match[2]
    if (set(values) == {"groupId", "artifactId", "version"}
            and values["groupId"] + ":" + values["artifactId"] == coordinate
            and re.fullmatch(r"[A-Za-z0-9_.+-]{1,120}", values["version"])):
        return values["version"]
    raise ValueError("Missing exact public Maven embedded version")


def inspect_archive(stream, size, depth=0, budget=None):
    require(type(size) is int and 0 < size <= MAX_ARCHIVE and depth <= MAX_DEPTH,
            "Maven archive size or depth outside review limits")
    budget = [MAX_EXPANDED, MAX_MEMBERS] if budget is None else budget
    members = []; metadata = []; nested = []; marker_rows = {k: [] for k in PUBLIC_TARGETS}
    classes = 0; names = {}
    stream.seek(0)
    with ZipFile(stream) as archive:
        entries = archive.infolist()
        require(entries and len(entries) <= budget[1], "Incomplete Maven archive member budget")
        budget[1] -= len(entries)
        for entry in entries:
            name = safe_member(entry.filename)
            mode = (entry.external_attr >> 16) & 0o170000
            require(name not in names and not entry.flag_bits & 1 and mode in (0, stat.S_IFDIR if entry.is_dir() else stat.S_IFREG),
                    "Duplicate, linked, encrypted or special Maven archive member")
            names[name] = entry.is_dir()
        for name in names:
            for parent in PurePosixPath(name).parents:
                p = parent.as_posix()
                require(p not in names or names[p], "Maven archive member has non-directory ancestor")
        for entry in entries:
            name = entry.filename.removesuffix("/")
            path_hash = sha(name.encode())
            if entry.is_dir():
                require(entry.file_size == 0, "Non-empty Maven archive directory")
                members.append([path_hash, "directory", 0, None]); continue
            require(0 <= entry.file_size <= MAX_ARCHIVE and entry.file_size <= budget[0],
                    "Maven archive expanded material outside review limits")
            budget[0] -= entry.file_size
            with archive.open(entry) as f:
                first = f.read(4); h = hashlib.sha256(first); count = len(first)
                child = name.lower().endswith((".jar", ".zip", ".war", ".ear")) or first in ZIP_MAGIC
                meta = metadata_identity(name)
                need_body = child or (meta is not None and meta[0] == "pom.properties" and meta[1] is not None)
                if need_body:
                    require(child or entry.file_size <= 65536, "Unexpected embedded Maven properties size")
                with SpooledTemporaryFile(max_size=4 * 1024 * 1024) as capture:
                    if need_body: capture.write(first)
                    for data in iter(lambda: f.read(1024 * 1024), b""):
                        count += len(data); h.update(data)
                        if need_body: capture.write(data)
                    # Reading each full member also verifies the publisher ZIP's CRC.
                    require(count == entry.file_size, "Truncated Maven archive member")
                    digest = h.hexdigest(); members.append([path_hash, "file", count, digest])
                    if child:
                        require(count > 0 and depth < MAX_DEPTH, "Uninspected nested Java archive")
                        nested.append({"pathSHA256":path_hash,"sha256":digest,"bytes":count,
                                       "inspection":inspect_archive(capture,count,depth+1,budget)})
                    elif meta is not None:
                        kind, coordinate = meta
                        row = {"pathSHA256":path_hash,"sha256":digest,"bytes":count,"kind":kind,"publicTarget":coordinate}
                        if kind == "pom.properties" and coordinate is not None:
                            capture.seek(0); row["version"] = metadata_version(capture.read(), coordinate)
                        metadata.append(row)
                    if name.endswith(".class"):
                        classes += 1
                        for coordinate, prefix in PUBLIC_TARGETS.items():
                            if name.startswith(prefix) or "/"+prefix in name:
                                marker_rows[coordinate].append([path_hash,digest,count])
    return {"entries":len(members),"classEntries":classes,"memberSetSHA256":sha(canonical(sorted(members))),
            "metadata":sorted(metadata,key=lambda x:x["pathSHA256"]),
            "publicNamespaceMarkers":{k:{"count":len(v),"identitySHA256":sha(canonical(sorted(v)))} for k,v in sorted(marker_rows.items())},
            "nested":sorted(nested,key=lambda x:x["pathSHA256"])}


def archive_row(stream, size, digest, *, expected=None):
    require(HEX.fullmatch(digest) and (expected is None or digest == expected),
            "Actual Maven archive bytes differ from prior physical inventory")
    row = {"sha256":digest,"bytes":size}
    try:
        row.update(status="inspected",inspection=inspect_archive(stream,size))
    except (ValueError, BadZipFile, RuntimeError, OSError, NotImplementedError, OverflowError):
        # Retain the actual top-level identity; never claim an incomplete
        # archive is absent, and do not output its member paths or error text.
        row.update(status="unresolved",reason="archive inspection incomplete")
    return row


def host_archive(path, root, expected=None):
    require(path.is_relative_to(root) and not root.is_symlink() and root.is_dir(), "Escaped actual isolated Maven input")
    cursor = path
    while cursor != root:
        require(not cursor.is_symlink() and cursor.exists(), "Unexpected linked or missing Maven input")
        cursor = cursor.parent
    require(path.is_file() and path.resolve().is_relative_to(root.resolve()), "Unexpected actual Maven archive file")
    with path.open("rb") as stream, SpooledTemporaryFile(max_size=4 * 1024 * 1024) as capture:
        before=os.fstat(stream.fileno()); size=0; h=hashlib.sha256()
        for data in iter(lambda:stream.read(1024*1024),b""):
            size+=len(data);h.update(data)
            if size<=MAX_ARCHIVE:capture.write(data)
        after=os.fstat(stream.fileno()); current=path.stat()
        def identity(info):return info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns
        require(identity(before)==identity(after)==identity(current) and size==after.st_size and not path.is_symlink(),
                "Maven archive changed while reading actual bytes")
        return archive_row(capture,size,h.hexdigest(),expected=expected)


def scope_report(repository, launcher, app, *, expected_repository, expected_launcher, application_sha, binding):
    """Bind every physical top-level JAR plus all nested source hashes.

    Only public artifact path labels from the isolated repository/launcher are
    retained. Application/nested filenames and all class names are hashed.
    Unknown nested origin or incomplete ZIP inspection are evidence gaps.
    """
    require({k:v["sha256"] for k,v in repository.items()} == expected_repository
            and {k:v["sha256"] for k,v in launcher.items()} == expected_launcher
            and bool(repository) and len(launcher)==51,
            "Maven archive scope differs from actual physical JAR sets")
    mode=binding.get("mode")
    require(mode in ("package","resolve","verify") and
            ((mode=="resolve" and app is None and application_sha is None) or
             (mode in ("package","verify") and isinstance(app,dict) and app.get("sha256")==application_sha
              and isinstance(application_sha,str) and HEX.fullmatch(application_sha))),
            "Actual application JAR identity or Maven execution mode differs")
    origins = {x["sha256"] for x in [*repository.values(),*launcher.values()]}
    summary = Counter()
    def visit(row, depth=0):
        summary["archives"] += 1
        require(HEX.fullmatch(row["sha256"]) and type(row["bytes"]) is int and row["bytes"] >= 0 and depth<=MAX_DEPTH,
                "Invalid actual Maven archive identity")
        if row["status"]=="unresolved":
            require(set(row)=={"sha256","bytes","status","reason"} and row["reason"]=="archive inspection incomplete", "Invalid unresolved Maven archive record")
            summary["uninspectedArchives"]+=1;return
        require(row["status"]=="inspected" and set(row)=={"sha256","bytes","status","inspection"}
                and 0<row["bytes"]<=MAX_ARCHIVE,"Unexpected Maven archive record")
        x=row["inspection"]
        require(set(x)=={"entries","classEntries","memberSetSHA256","metadata","publicNamespaceMarkers","nested"}
                and type(x["entries"]) is int and 0<x["entries"]<=MAX_MEMBERS
                and type(x["classEntries"]) is int and 0<=x["classEntries"]<=x["entries"]
                and HEX.fullmatch(x["memberSetSHA256"]) and set(x["publicNamespaceMarkers"])==set(PUBLIC_TARGETS),
                "Invalid Maven archive inspection")
        for marker in x["publicNamespaceMarkers"].values():
            require(set(marker)=={"count","identitySHA256"} and type(marker["count"]) is int and 0<=marker["count"]<=x["classEntries"] and HEX.fullmatch(marker["identitySHA256"]),"Invalid Maven public namespace identity")
        for group in (x["metadata"],x["nested"]):
            paths=[v["pathSHA256"] for v in group]
            require(paths==sorted(set(paths)) and len(paths)<=x["entries"] and all(HEX.fullmatch(p) for p in paths),"Invalid Maven nested identity set")
        for m in x["metadata"]:
            keys={"pathSHA256","sha256","bytes","kind","publicTarget"}
            target=m["publicTarget"]
            if m["kind"]=="pom.properties" and target is not None:
                keys.add("version");require(re.fullmatch(r"[A-Za-z0-9_.+-]{1,120}",m["version"]),"Invalid public embedded Maven version")
            require(set(m)==keys and m["kind"] in ("pom.properties","pom.xml") and target in {*PUBLIC_TARGETS,None}
                    and HEX.fullmatch(m["sha256"]) and type(m["bytes"]) is int and 0<=m["bytes"]<=MAX_ARCHIVE,"Invalid Maven embedded metadata identity")
        summary["classEntries"]+=x["classEntries"];summary["embeddedMetadata"]+=len(x["metadata"])
        for child in x["nested"]:
            require(set(child)=={"pathSHA256","sha256","bytes","inspection"},"Invalid nested archive identity")
            summary["nestedArchives"]+=1
            if child["sha256"] not in origins:summary["unboundNestedArchives"]+=1
            visit({k:v for k,v in child.items() if k!="pathSHA256"}|{"status":"inspected"},depth+1)
    for row in [*repository.values(),*launcher.values()]+([app] if app is not None else []):visit(row)
    counts={key:summary[key] for key in ("archives","classEntries","embeddedMetadata","nestedArchives","unboundNestedArchives","uninspectedArchives")}
    return {"schema":SCHEMA,"binding":binding,"repositoryArchives":repository,"launcherArchives":launcher,"application":app,
            "counts":counts,"physicalArchiveCoverageComplete":not (counts["unboundNestedArchives"] or counts["uninspectedArchives"]),
            "advisoryDisposition":"none; all original findings remain in the original advisory reports; arbitrary class relocation requires independent review"}
