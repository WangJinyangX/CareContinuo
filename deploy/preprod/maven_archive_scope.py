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
from xml.etree import ElementTree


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
SCHEMA = "actual-maven-archive-scope-v3"
# Narrow compatibility for five exact public vendor JARs, verified against the
# actual run 52664057972 bytes and full CRC. The 15 entries are zero-byte ZIP
# directory records from an old writer with a precise malformed Unix type mask.
# No other archive, path or special/link type is normalized.
PUBLIC_FORMAT_PROOF_SHA256 = "194bce2bde60e77ff9fb057b06202704fdfde360b4312f97c28d4ba1727eb415"
LEGACY_EMPTY_DIRECTORY_ARCHIVES = {'1c150e3d2df4b4237b47e28fea2079fb0da324578d5cca6a5fed2e37a62082ec': {'bytes': 241614,
                                                                      'pathSHA256': ['056b2a27fb596b607019407d65a739433fe0ac15ee9a3c99e1aad96e54574083',
                                                                                     '104013549d7a4323a349380cef87de385daf10b4cc36f687e341da50cc32b826',
                                                                                     '86d10a6b0909fae2cdea256eb8fbb7fa2627fb678516e3f9f98a2d8a48bf6bde']},
 '4fccff8382aafc589962c4edb262f6aa595e34f1e11e61057d1c6a96e8fc7323': {'bytes': 4722,
                                                                      'pathSHA256': ['056b2a27fb596b607019407d65a739433fe0ac15ee9a3c99e1aad96e54574083',
                                                                                     'a6e8c29f67155426975218b4ecbf71531069fbd94ffe5012016d114923e8f8b0',
                                                                                     'fb38b17882f5edc2b2a262abff50fe2cc343d1ffdfb73b384ddf21cac3b3d1e4']},
 '61988e54486a5dc38f06c70fdae5b108556c63bd433697b9f4305fcdb30fa40e': {'bytes': 13538,
                                                                      'pathSHA256': ['056b2a27fb596b607019407d65a739433fe0ac15ee9a3c99e1aad96e54574083',
                                                                                     '2a73af6f4c5b35c584c958ca730a27f2c0ea82c1c36a397220b31cfcfc118b00',
                                                                                     'd959491d550fffb46d3c374beb8fd0c7aa6535eb11d99f47732a0b5948c95f81']},
 '766ad2a0783f2687962c8ad74ceecc38a28b9f72a2d085ee438b7813e928d0c7': {'bytes': 19936,
                                                                      'pathSHA256': ['056b2a27fb596b607019407d65a739433fe0ac15ee9a3c99e1aad96e54574083',
                                                                                     '3987aa400df764e91831393646dad2e5465fdffe1a140205bad8e1adddb7cb35',
                                                                                     'b1cf9de51c82d83548de32797f9baaf148f1907b06eb66ac41e04c59496ae3e6']},
 'ee58568ea5945dcf988551501655183dc184e23e45a8e013fdfd9036194e6f7b': {'bytes': 97552,
                                                                      'pathSHA256': ['056b2a27fb596b607019407d65a739433fe0ac15ee9a3c99e1aad96e54574083',
                                                                                     '3df3cf58055119ff2a853f5b6ecb5c1cca41ab9f79f5231ebba330a47c97c469',
                                                                                     'ca5d948c83ca4d1902ff0ab50c1381af40cf0e809088f41230d5f594822642f3']}}
# Exact official Spring Boot 4.1.3 mother and two verified embedded archives.
# The jarmode is byte-identical to the publisher checksum; the loader is a
# distinct publisher repack with 121 exact logical members and two generated
# manifest brand attributes changed. Public source/standalone/member/notice
# proof remains independently reviewable. Neither origin waives any advisory.
EMBEDDED_PUBLIC_MOTHER_SHA256 = "fe57247f82411a82aa6bdc0b917799c45f3381adf16e89739ae4cb3a82166de8"
EMBEDDED_PUBLIC_MOTHER_BYTES = 343674
EMBEDDED_PUBLIC_ORIGINS = {'0c5d09175bd768a0f858dbf0bb355e2a4960978eb90c9aae43b14c61844fbeaa': {'bytes': 56030,
                                                                      'coordinate': 'org.springframework.boot:spring-boot-jarmode-tools',
                                                                      'identityKind': 'same-byte official Maven Central SHA256',
                                                                      'licenseAndNoticeSHA256': {'META-INF/LICENSE.txt': '7200000367e0e8b47822d563a5ddd2dd3a97cc05b32bd7dbcc7b4eeb92b76628',
                                                                                                 'META-INF/NOTICE.txt': '732ef28940c4ec31ceca4bd40c0548bbc03cf9c75c2f7712f5012b88a26ad852'},
                                                                      'memberSetSHA256': '25a1e6cde054749ac2b1edd22966a92fa89ff862dba13988b86ba85e182ce4e9',
                                                                      'path': 'META-INF/jarmode/spring-boot-jarmode-tools.jar',
                                                                      'sha256': '60b7db68a4e05ff0840705539a3635d90b06c99dff09c5bfb8fd566e4a9622e7',
                                                                      'standaloneSHA256': '60b7db68a4e05ff0840705539a3635d90b06c99dff09c5bfb8fd566e4a9622e7',
                                                                      'version': '4.1.3'},
 '313ad73e82c3d9c97f5de1c817e97db82e26760372b1f62eca69d82185ae6ec1': {'bytes': 204025,
                                                                      'coordinate': 'org.springframework.boot:spring-boot-loader',
                                                                      'identityKind': 'same official version and exact logical '
                                                                                      'members with two publisher-generated '
                                                                                      'manifest fields changed; distinct archive '
                                                                                      'SHA',
                                                                      'licenseAndNoticeSHA256': {'META-INF/LICENSE.txt': '7200000367e0e8b47822d563a5ddd2dd3a97cc05b32bd7dbcc7b4eeb92b76628',
                                                                                                 'META-INF/NOTICE.txt': '732ef28940c4ec31ceca4bd40c0548bbc03cf9c75c2f7712f5012b88a26ad852'},
                                                                      'memberSetSHA256': '747cd46c9daf443138c5be241c58d105007e41b8977ce4fcb06855245843b289',
                                                                      'path': 'META-INF/loader/spring-boot-loader.jar',
                                                                      'sha256': '77eb4d39a89b9780ea9634a35c3fb0034f6ef9d667cc0b7685f368b5ee4ac51c',
                                                                      'standaloneSHA256': 'd80b38a069c417c00b42646e3f59ee72344cb58cb22399f7b648c036110cf0ae',
                                                                      'version': '4.1.3'}}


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


def metadata_pom_version(raw, coordinate):
    # This is a bounded declaration check, not an effective Maven model or
    # an arbitrary remote XML/parser invocation. Only the existing six public
    # coordinates may leave the physical archive as an advisory input.
    require(0<len(raw)<=65536 and b"\x00" not in raw and b"<!DOCTYPE" not in raw.upper()
            and b"<!ENTITY" not in raw.upper(),"Unsupported public Maven XML metadata")
    try:
        doc=ElementTree.fromstring(raw)
    except ElementTree.ParseError as exc:
        raise ValueError("Invalid public Maven XML metadata") from exc
    namespace="{http://maven.apache.org/POM/4.0.0}" if doc.tag=="{http://maven.apache.org/POM/4.0.0}project" else ""
    require(doc.tag==namespace+"project","Unexpected public Maven XML root")
    def literal(node, key):
        if node is None:return None
        children=node.findall(namespace+key)
        require(len(children)<=1,"Ambiguous public Maven XML declaration")
        if not children:return None
        child=children[0];value=(child.text or "").strip()
        require(not list(child) and re.fullmatch(r"[A-Za-z0-9_.+-]{1,120}",value),"Nonliteral public Maven XML identity")
        return value
    parents=doc.findall(namespace+"parent");require(len(parents)<=1,"Ambiguous public Maven XML parent")
    parent=parents[0] if parents else None
    group=literal(doc,"groupId") or literal(parent,"groupId")
    artifact=literal(doc,"artifactId")
    version=literal(doc,"version") or literal(parent,"version")
    require(group is not None and artifact is not None and group+":"+artifact==coordinate and version is not None,
            "Different or incomplete public Maven XML identity")
    return version


def declared_metadata_pairs(rows):
    # Same physical archive and same exact metadata parent. Two versions in
    # separate archives are legitimate independent declared inputs; ambiguous
    # duplicates or an unmatched pair within one archive stay a hard gap.
    by_target={}
    for m in rows:
        target=m.get("publicTarget")
        if target is None:continue
        require(target in PUBLIC_TARGETS and m.get("kind") in {"pom.xml","pom.properties"}
                and re.fullmatch(r"[A-Za-z0-9_.+-]{1,120}",m.get("version",""))
                and HEX.fullmatch(m.get("publicParentSHA256","")),"Incomplete public Maven metadata pair")
        group=by_target.setdefault(target,{})
        require(m["kind"] not in group,"Duplicate public Maven metadata declaration")
        group[m["kind"]]=m
    result=set()
    for target,group in by_target.items():
        require(set(group)=={"pom.properties","pom.xml"},"Unpaired public Maven metadata declaration")
        props,pom=group["pom.properties"],group["pom.xml"]
        require(props["version"]==pom["version"] and props["publicParentSHA256"]==pom["publicParentSHA256"],
                "Conflicting public Maven metadata declarations")
        result.add((target,props["version"]))
    return result


def inspect_archive(stream, size, depth=0, budget=None, archive_sha=None):
    require(type(size) is int and 0 < size <= MAX_ARCHIVE and depth <= MAX_DEPTH,
            "Maven archive size or depth outside review limits")
    budget = [MAX_EXPANDED, MAX_MEMBERS] if budget is None else budget
    members = []; metadata = []; nested = []; marker_rows = {k: [] for k in PUBLIC_TARGETS}
    classes = 0; names = {}; legacy_dirs=[]
    stream.seek(0)
    legacy=LEGACY_EMPTY_DIRECTORY_ARCHIVES.get(archive_sha)
    if legacy is not None:
        # Verify the exact whole public archive bytes before even considering
        # the exceptional directory representation, including nested inputs.
        require(size==legacy["bytes"] and hashlib.file_digest(stream,"sha256").hexdigest()==archive_sha,
                "Exact legacy empty-directory archive identity differs")
        stream.seek(0)
    with ZipFile(stream) as archive:
        entries = archive.infolist()
        require(entries and len(entries) <= budget[1], "Incomplete Maven archive member budget")
        budget[1] -= len(entries)
        for entry in entries:
            name = safe_member(entry.filename)
            mode = (entry.external_attr >> 16) & 0o170000
            compatible=(legacy is not None and entry.is_dir() and sha(name.encode()) in legacy["pathSHA256"]
                        and entry.create_system==3 and entry.external_attr==0xffff0010
                        and entry.file_size==entry.compress_size==entry.CRC==entry.flag_bits==0 and entry.extra==b"")
            require(name not in names and not entry.flag_bits & 1 and (compatible or mode in (0, stat.S_IFDIR if entry.is_dir() else stat.S_IFREG)),
                    "Duplicate, linked, encrypted or special Maven archive member")
            names[name] = entry.is_dir()
            if compatible:
                legacy_dirs.append({"pathSHA256":sha(name.encode()),"createSystem":3,"externalAttrHex":"ffff0010","bytes":0,"compressedBytes":0,"CRC32":0,"flagBits":0,"extraBytes":0})
        require(sorted(x["pathSHA256"] for x in legacy_dirs)==(legacy["pathSHA256"] if legacy is not None else []),
                "Exact reviewed legacy directory set differs")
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
                need_body = child or (meta is not None and meta[1] is not None)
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
                                       "inspection":inspect_archive(capture,count,depth+1,budget,digest)})
                    elif meta is not None:
                        kind, coordinate = meta
                        row = {"pathSHA256":path_hash,"sha256":digest,"bytes":count,"kind":kind,"publicTarget":coordinate}
                        if coordinate is not None:
                            capture.seek(0); body=capture.read()
                            row["version"]=(metadata_version(body,coordinate) if kind=="pom.properties" else metadata_pom_version(body,coordinate))
                            row["publicParentSHA256"]=sha(PurePosixPath(name).parent.as_posix().encode())
                        metadata.append(row)
                    if name.endswith(".class"):
                        classes += 1
                        for coordinate, prefix in PUBLIC_TARGETS.items():
                            if name.startswith(prefix) or "/"+prefix in name:
                                marker_rows[coordinate].append([path_hash,digest,count])
    declared_metadata_pairs(metadata)
    return {"entries":len(members),"classEntries":classes,"memberSetSHA256":sha(canonical(sorted(members))),
            "metadata":sorted(metadata,key=lambda x:x["pathSHA256"]),
            "publicNamespaceMarkers":{k:{"count":len(v),"identitySHA256":sha(canonical(sorted(v)))} for k,v in sorted(marker_rows.items())},
            "nested":sorted(nested,key=lambda x:x["pathSHA256"]),"legacyEmptyDirectories":sorted(legacy_dirs,key=lambda x:x["pathSHA256"])}


def archive_row(stream, size, digest, *, expected=None):
    require(HEX.fullmatch(digest) and (expected is None or digest == expected),
            "Actual Maven archive bytes differ from prior physical inventory")
    row = {"sha256":digest,"bytes":size}
    try:
        row.update(status="inspected",inspection=inspect_archive(stream,size,archive_sha=digest))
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
    # The independent exact origin review applies only if this same actual
    # physical mother archive and both exact nested publisher materials exist.
    # Unknown child signatures, changed source or missing nested proof never
    # inherit a parent's Maven coordinate or an advisory decision.
    embedded={}
    for mother in [*repository.values(),*launcher.values()]:
        if mother["sha256"]!=EMBEDDED_PUBLIC_MOTHER_SHA256 or mother["status"]!="inspected":continue
        require(mother["bytes"]==EMBEDDED_PUBLIC_MOTHER_BYTES,"Actual embedded public parent archive size differs")
        children={x["pathSHA256"]:x for x in mother["inspection"]["nested"]}
        require(len(children)==len(mother["inspection"]["nested"]) and set(children)==set(EMBEDDED_PUBLIC_ORIGINS),"Actual fixed public embedded archive set differs")
        for path_sha,expected in EMBEDDED_PUBLIC_ORIGINS.items():
            child=children[path_sha]
            require(child.get("sha256")==expected["sha256"] and child.get("bytes")==expected["bytes"] and
                    child.get("inspection",{}).get("memberSetSHA256")==expected["memberSetSHA256"],"Actual fixed public embedded archive identity differs")
            embedded[path_sha]={"motherSHA256":EMBEDDED_PUBLIC_MOTHER_SHA256,"pathSHA256":path_sha,**expected,
                                "publicFormatProofSHA256":PUBLIC_FORMAT_PROOF_SHA256}
    origins.update(x["sha256"] for x in embedded.values())
    summary = Counter()
    declared_coordinates=set()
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
        require(set(x)=={"entries","classEntries","memberSetSHA256","metadata","publicNamespaceMarkers","nested","legacyEmptyDirectories"}
                and type(x["entries"]) is int and 0<x["entries"]<=MAX_MEMBERS
                and type(x["classEntries"]) is int and 0<=x["classEntries"]<=x["entries"]
                and HEX.fullmatch(x["memberSetSHA256"]) and set(x["publicNamespaceMarkers"])==set(PUBLIC_TARGETS),
                "Invalid Maven archive inspection")
        reviewed_dirs=LEGACY_EMPTY_DIRECTORY_ARCHIVES.get(row["sha256"])
        expected_dirs=[] if reviewed_dirs is None else [{"pathSHA256":path,"createSystem":3,"externalAttrHex":"ffff0010","bytes":0,"compressedBytes":0,"CRC32":0,"flagBits":0,"extraBytes":0} for path in reviewed_dirs["pathSHA256"]]
        require(x["legacyEmptyDirectories"]==expected_dirs and (reviewed_dirs is None or row["bytes"]==reviewed_dirs["bytes"]),"Actual exact reviewed legacy directory evidence differs")
        summary["reviewedLegacyEmptyDirectories"]+=len(expected_dirs)
        for marker in x["publicNamespaceMarkers"].values():
            require(set(marker)=={"count","identitySHA256"} and type(marker["count"]) is int and 0<=marker["count"]<=x["classEntries"] and HEX.fullmatch(marker["identitySHA256"]),"Invalid Maven public namespace identity")
        for group in (x["metadata"],x["nested"]):
            paths=[v["pathSHA256"] for v in group]
            require(paths==sorted(set(paths)) and len(paths)<=x["entries"] and all(HEX.fullmatch(p) for p in paths),"Invalid Maven nested identity set")
        for m in x["metadata"]:
            keys={"pathSHA256","sha256","bytes","kind","publicTarget"}
            target=m["publicTarget"]
            if target is not None:
                keys.update(("version","publicParentSHA256"));require(re.fullmatch(r"[A-Za-z0-9_.+-]{1,120}",m["version"])
                    and HEX.fullmatch(m["publicParentSHA256"]),"Invalid public embedded Maven version")
            require(set(m)==keys and m["kind"] in ("pom.properties","pom.xml") and target in {*PUBLIC_TARGETS,None}
                    and HEX.fullmatch(m["sha256"]) and type(m["bytes"]) is int and 0<=m["bytes"]<=MAX_ARCHIVE,"Invalid Maven embedded metadata identity")
        declared_coordinates.update(declared_metadata_pairs(x["metadata"]))
        summary["classEntries"]+=x["classEntries"];summary["embeddedMetadata"]+=len(x["metadata"])
        for child in x["nested"]:
            require(set(child)=={"pathSHA256","sha256","bytes","inspection"},"Invalid nested archive identity")
            summary["nestedArchives"]+=1
            if child["sha256"] not in origins:summary["unboundNestedArchives"]+=1
            visit({k:v for k,v in child.items() if k!="pathSHA256"}|{"status":"inspected"},depth+1)
    for row in [*repository.values(),*launcher.values()]+([app] if app is not None else []):visit(row)
    counts={key:summary[key] for key in ("archives","classEntries","embeddedMetadata","nestedArchives","unboundNestedArchives","uninspectedArchives","reviewedLegacyEmptyDirectories")}
    return {"schema":SCHEMA,"binding":binding,"repositoryArchives":repository,"launcherArchives":launcher,"application":app,
            "counts":counts,"verifiedEmbeddedPublicOrigins":[embedded[k] for k in sorted(embedded)],
            "declaredPublicMetadataCoordinates":[list(x) for x in sorted(declared_coordinates)],
            "publicMetadataCoordinateRole":"same-archive POM/properties declaration only; not executable ownership or advisory clearance",
            "physicalArchiveCoverageComplete":not (counts["unboundNestedArchives"] or counts["uninspectedArchives"]),
            "advisoryDisposition":"none; all original findings remain in the original advisory reports; arbitrary class relocation requires independent review"}


def embedded_coordinates(report):
    # The caller revalidates this report against the physical archive scope.
    # These additional actual public GAVs are audited, not treated as clearance.
    return {(x["coordinate"],x["version"]) for x in report["verifiedEmbeddedPublicOrigins"]}


def advisory_coordinates(physical_coordinates, report):
    # The original repository coordinates, exact publisher/repackage origins,
    # and narrowly allowed recursive declared metadata all go to the same
    # stage's full advisory query. Never relabel declarations as verified code.
    require(report.get("schema")==SCHEMA,"Different Maven archive coverage schema")
    declared=report.get("declaredPublicMetadataCoordinates")
    require(type(declared) is list and all(type(x) is list and len(x)==2 and x[0] in PUBLIC_TARGETS
            and isinstance(x[1],str) and re.fullmatch(r"[A-Za-z0-9_.+-]{1,120}",x[1]) for x in declared),
            "Invalid declared public metadata coordinates")
    require(declared==sorted([list(x) for x in set(map(tuple,declared))]),"Ambiguous declared metadata coordinate set")
    actual=set()
    def visit(row):
        if row.get("status")=="unresolved":return  # existing physical-coverage hard gate retains this gap
        inspection=row["inspection"]
        actual.update(declared_metadata_pairs(inspection["metadata"]))
        for child in inspection["nested"]:visit(child)
    for row in [*report["repositoryArchives"].values(),*report["launcherArchives"].values()]+([report["application"]] if report["application"] is not None else []):visit(row)
    require(declared==[list(x) for x in sorted(actual)],"Public metadata query coordinates differ from actual recursive archive declarations")
    return set(physical_coordinates)|embedded_coordinates(report)|actual
