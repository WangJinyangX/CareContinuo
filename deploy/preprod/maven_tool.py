"""Bind the actual Maven wrapper launcher separately from its resolved realm.

The public archive/JAR inventory comes from the same independently reviewed
Apache Maven 3.10.3 distribution. Controlled Linux jobs use the original
mvnw goals and a fresh exact wrapper cache; developers retain normal mvnw.
"""
import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import ssl
import subprocess
import sys
import time
from tempfile import TemporaryFile
import urllib.error
import urllib.request
from urllib.parse import urlsplit
from zipfile import ZipFile
from xml.etree import ElementTree

SPEC = Path(__file__).with_name("maven-toolchain-3.10.3.json")
PROPERTIES = Path(".mvn/wrapper/maven-wrapper.properties")
WRAPPER = Path("mvnw")
COMMON_FLAGS=["-X","-B","-ntp","-C","-Dstyle.color=never"]
COMMANDS = {
    "verify": [*COMMON_FLAGS, "verify"],
    "resolve": [*COMMON_FLAGS, "dependency:resolve"],
    "package": [*COMMON_FLAGS, "-Dmaven.test.skip=true", "-Dmaven.resolver.transport=wagon",
                "-Dmaven.wagon.http.retryHandler.count=3", "package"],
}
MAVEN_POM=Path("pom.xml")
SUREFIRE_DIRECTORY=Path("target/surefire-reports")
VERIFY_APPLICATION=Path("target/carecontinuo-api.jar")
VERIFY_APPLICATION_MAX_BYTES=192*1024*1024
# Six tracked suites, 17 tests in the actual previous verify job 52606997592.
# Additional actual passing suites are supported; an old source result cannot
# replace current Surefire reports or silently lose one of these tests.
SUREFIRE_BASELINE={"app.carecontinuo.scheduling.AppointmentWindowTest":2,"app.carecontinuo.scheduling.RevisitWindowTest":3,
                   "app.carecontinuo.notification.NotificationQueriesTest":2,"app.carecontinuo.agent.AgentCandidateFeedbackTest":3,
                   "app.carecontinuo.care.DocumentTextTest":4,"app.carecontinuo.followup.FollowupPolicyTest":3}
SUREFIRE_FIELDS=("tests","failures","errors","skipped")
PLUGIN_REALM=re.compile(r"plugin>([A-Za-z0-9_.+-]+):([A-Za-z0-9_.+-]+):([A-Za-z0-9_.+-]+)")
INCLUDED=re.compile(r"[A-Za-z0-9_.+-]+(?::[A-Za-z0-9_.+-]+){3,4}")
# Exact effective owner and independently reviewed repair contracts for the
# project's original Maven lifecycle goals. Extra real realms/dependencies
# remain measured and audited; a selected repaired version is never inferred
# merely from a declared POM or similarly named plugin.
REVIEWED_REALMS={
    "org.apache.maven.plugins:maven-compiler-plugin:3.16.0":{"org.apache.maven.shared:maven-shared-utils":"3.5.0","commons-io:commons-io":"2.22.0"},
    "org.apache.maven.plugins:maven-resources-plugin:3.5.0":{"org.apache.maven.shared:maven-filtering":"3.5.1","org.codehaus.plexus:plexus-utils":"3.6.1"},
    "org.apache.maven.plugins:maven-jar-plugin:3.5.1":{"org.apache.maven:maven-archiver":"3.7.0","org.codehaus.plexus:plexus-archiver":"4.16.1"},
    "org.springframework.boot:spring-boot-maven-plugin:4.1.3":{"org.apache.maven.plugins:maven-shade-plugin":"3.6.2","org.apache.commons:commons-compress":"1.28.0","org.apache.commons:commons-lang3":"3.21.0","org.codehaus.plexus:plexus-utils":"3.6.4"},
    "org.apache.maven.plugins:maven-surefire-plugin:3.5.6":{},
    "org.apache.maven.plugins:maven-dependency-plugin:3.11.0":{"commons-beanutils:commons-beanutils":"1.11.0","commons-io:commons-io":"2.22.0","org.apache.commons:commons-lang3":"3.21.0","org.apache.maven.shared:maven-shared-utils":"3.5.0","org.codehaus.plexus:plexus-utils":"4.0.3","org.codehaus.plexus:plexus-archiver":"4.16.1","org.codehaus.plexus:plexus-io":"3.8.3"},
}
REQUIRED_REALMS={"resolve":{"org.apache.maven.plugins:maven-dependency-plugin:3.11.0"},
                 "package":{"org.apache.maven.plugins:maven-resources-plugin:3.5.0","org.apache.maven.plugins:maven-compiler-plugin:3.16.0","org.apache.maven.plugins:maven-jar-plugin:3.5.1","org.springframework.boot:spring-boot-maven-plugin:4.1.3"},
                 "verify":{"org.apache.maven.plugins:maven-resources-plugin:3.5.0","org.apache.maven.plugins:maven-compiler-plugin:3.16.0","org.apache.maven.plugins:maven-jar-plugin:3.5.1","org.springframework.boot:spring-boot-maven-plugin:4.1.3","org.apache.maven.plugins:maven-surefire-plugin:3.5.6"}}




def sha(path, name="sha256"):
    with path.open("rb") as f:
        return hashlib.file_digest(f, name).hexdigest()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def archive_identity(archive, spec):
    if (archive.is_symlink() or not archive.is_file() or archive.stat().st_size != spec["bytes"]
            or sha(archive) != spec["sha256"] or sha(archive, "sha512") != spec["sha512"]):
        raise ValueError("Exact official Maven archive length or digest differs")
    return {"bytes": spec["bytes"], "sha256": spec["sha256"], "sha512": spec["sha512"]}


def fetch(archive, spec, events):
    url = spec["canonicalSource"]
    origin = urlsplit(url)
    expected = "/maven/maven-3/" + spec["version"] + "/binaries/apache-maven-" + spec["version"] + "-bin.zip"
    if (origin.scheme != "https" or origin.netloc != "downloads.apache.org" or origin.path != expected
            or origin.query or origin.fragment or archive.exists()):
        raise ValueError("Unexpected official canonical Maven archive source")
    opener = urllib.request.build_opener(NoRedirect())
    partial = archive.with_suffix(".zip.partial")
    done, retries = 0, 0
    while done < spec["bytes"]:
        start = done
        headers = {"Accept-Encoding": "identity"}
        if start:
            headers["Range"] = f"bytes={start}-{spec['bytes']-1}"
        request = urllib.request.Request(url, headers=headers)
        try:
            with opener.open(request, timeout=90) as response:
                expected_range = f"bytes {start}-{spec['bytes']-1}/{spec['bytes']}"
                if (start and (response.status != 206 or response.headers.get("Content-Range") != expected_range)) or (not start and response.status != 200):
                    raise ValueError("Official Maven response does not match the requested range")
                if response.headers.get("Content-Length") is not None and int(response.headers["Content-Length"]) != spec["bytes"]-start:
                    raise ValueError("Official Maven response length differs")
                with partial.open("ab") as out:
                    while True:
                        incomplete = False
                        try:
                            block = response.read(256*1024)
                        except http.client.IncompleteRead as error:
                            block, incomplete = error.partial, True
                        if not block:
                            break
                        done += len(block)
                        if done > spec["bytes"]:
                            raise ValueError("Official Maven response exceeded locked length")
                        out.write(block)
                        if incomplete:
                            break
        except urllib.error.HTTPError:
            raise  # No rate-limit circumvention, alternate source, or identity.
        except (urllib.error.URLError, ssl.SSLEOFError, TimeoutError, ConnectionResetError, ConnectionAbortedError) as error:
            reason = error.reason if isinstance(error, urllib.error.URLError) else error
            if not isinstance(reason, (ssl.SSLEOFError, TimeoutError, ConnectionResetError, ConnectionAbortedError)):
                raise
            events.append({"offset": done, "interruption": type(reason).__name__})
        events.append({"start": start, "received": done-start})
        if done < spec["bytes"]:
            retries += 1
            if retries > 3:
                raise ValueError("Official Maven archive incomplete; preserve partial")
            time.sleep(2**(retries-1))
    archive_identity(partial, spec)
    partial.rename(archive)
    return archive_identity(archive, spec)


def wrapper_properties(path, spec):
    rows = {}
    for line in path.read_text(encoding="utf8").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        k, sep, v = line.partition("=")
        if not sep or k in rows or not v.strip():
            raise ValueError("Invalid or duplicate wrapper property")
        rows[k] = v.strip()
    if rows != {"wrapperVersion": "3.3.4", "distributionType": "only-script",
                "distributionUrl": spec["source"], "distributionSha256Sum": spec["sha256"]}:
        raise ValueError("Maven wrapper does not select the reviewed exact archive")
    return rows


def url_hash(url):
    # Exact ASCII Java String.hashCode used by the tracked POSIX mvnw.
    value = 0
    if not url.isascii():
        raise ValueError("Only the exact known ASCII URL is supported")
    for char in url:
        value = (value*31+ord(char)) % (2**32)
    return format(value, "x")


def wrapper_home(user_home, spec):
    return user_home/"wrapper"/"dists"/("apache-maven-"+spec["version"])/url_hash(spec["source"])


def unpack(archive, home, spec):
    archive_identity(archive, spec)
    home.mkdir(parents=True, exist_ok=False)
    seen = set()
    with ZipFile(archive) as z:
        for entry in z.infolist():
            path = PurePosixPath(entry.filename)
            if (path.is_absolute() or ".." in path.parts or not path.parts or path.parts[0] != "apache-maven-"+spec["version"]
                    or "\\" in entry.filename or (entry.external_attr>>16)&0o170000==0o120000
                    or path.as_posix().casefold() in seen):
                raise ValueError("Unexpected official Maven archive member")
            seen.add(path.as_posix().casefold())
            target = home.joinpath(*path.parts[1:])
            if entry.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            if not path.parts[1:]:
                raise ValueError("Unexpected Maven archive root file")
            target.parent.mkdir(parents=True, exist_ok=True)
            with z.open(entry) as source, target.open("xb") as out:
                shutil.copyfileobj(source,out)
            if path.parts[-2:] == ("bin", "mvn"):
                target.chmod(0o755)
    (home/"mvnw.url").write_text(spec["source"]+"\n", encoding="ascii")
    return launcher_jars(home, spec)


def launcher_jars(home, spec):
    if home.is_symlink() or not home.is_dir():
        raise ValueError("Missing physical Maven home")
    actual = {}
    for directory in ("boot", "lib"):
        scan = home/directory
        if scan.is_symlink() or not scan.is_dir():
            raise ValueError("Missing launcher library directory")
        for path in scan.rglob("*"):
            if path.is_symlink():
                raise ValueError("Unexpected linked Maven input")
            if path.is_file() and path.suffix == ".jar":
                actual[path.relative_to(home).as_posix()] = sha(path)
    expected = {row["path"]: row["sha256"] for row in spec["jars"]}
    if len(expected) != 51 or len(spec["jars"]) != len(expected) or actual != expected:
        raise ValueError("Actual Maven boot/lib inputs differ from the reviewed official archive")
    return actual


def launcher_and_notices(home, spec):
    expected=spec["launcherAndNotices"]
    if set(expected)!={"LICENSE","NOTICE","bin/mvn","bin/m2.conf"}:raise ValueError("Missing exact launcher or distribution legal files")
    actual={}
    for name in expected:
        path=home/name
        if path.is_symlink() or not path.is_file():raise ValueError("Missing physical launcher/legal file")
        actual[name]={"bytes":path.stat().st_size,"sha256":sha(path)}
    if actual!=expected:raise ValueError("Actual Maven launcher/legal files differ from official archive")
    return actual


def checked_version(raw, home, spec):
    # Preserve unmodified raw text in the receipt; use only color escapes for
    # deterministic plain-output parsing of the actual wrapper version/home.
    lines = re.sub(r"\x1b\[[0-9;]*m", "", raw).splitlines()
    versions = [x for x in lines if x.startswith("Apache Maven ")]
    homes = [x[len("Maven home: "):] for x in lines if x.startswith("Maven home: ")]
    if (len(versions) != 1 or not re.fullmatch(r"Apache Maven "+re.escape(spec["version"])+r" \([a-f0-9]{40}\)", versions[0])
            or len(homes) != 1 or Path(homes[0]).resolve() != home.resolve()):
        raise ValueError("The real Maven wrapper selected another runtime version or home")
    return homes[0]


def verify_realm_contract(realms,mode):
    if mode not in REQUIRED_REALMS or not isinstance(realms,dict):raise ValueError("Unknown actual Maven mode or classrealm mapping")
    expected_owner={key.rsplit(":",1)[0]:key for key in REVIEWED_REALMS}
    measured={}
    for realm,items in realms.items():
        parsed=PLUGIN_REALM.fullmatch(realm)
        if not parsed or not isinstance(items,list) or not items:raise ValueError("Malformed or empty actual Maven plugin realm")
        group,artifact,version=parsed.groups();coordinate=group+":"+artifact+":"+version;kind=group+":"+artifact
        if kind in expected_owner and coordinate!=expected_owner[kind]:raise ValueError("Actual Maven plugin realm selected another owner version")
        if coordinate in REVIEWED_REALMS:
            actual={}
            for value in items:
                if not INCLUDED.fullmatch(value):raise ValueError("Malformed actual Maven included dependency")
                parts=value.split(":");actual.setdefault(parts[0]+":"+parts[1],set()).add(parts[-1])
            if any(actual.get(name)!= {version} for name,version in REVIEWED_REALMS[coordinate].items()):
                raise ValueError("Actual Maven lifecycle did not select the exact repaired plugin dependency")
        measured[coordinate]=True
    if not REQUIRED_REALMS[mode]<=measured.keys():raise ValueError("Missing exact required actual Maven plugin owners")


def classrealm_projection(lines,mode):
    # Exact actual Maven DEBUG records only. Never emit other debug settings,
    # user/environment data, raw credentials or private Maven configuration.
    if mode not in REQUIRED_REALMS:raise ValueError("Unknown actual Maven mode")
    realms={};current=None
    for raw in lines:
        line=raw.rstrip("\r\n")
        if line.startswith("[DEBUG] Populating class realm "):
            current=line.removeprefix("[DEBUG] Populating class realm ")
            if not PLUGIN_REALM.fullmatch(current):
                if current.startswith("plugin>"):raise ValueError("Malformed actual plugin realm")
                current=None
            else:realms.setdefault(current,set())
        elif line.startswith("[DEBUG]   Included: ") and current is not None:
            value=line.removeprefix("[DEBUG]   Included: ")
            if not INCLUDED.fullmatch(value):raise ValueError("Unexpected actual plugin-realm artifact record")
            realms[current].add(value)
    projection={realm:sorted(items) for realm,items in sorted(realms.items())}
    verify_realm_contract(projection,mode)
    return projection


def maven_jars_for_realms(realms):
    def path(group,artifact,kind,version,classifier=None):
        if kind=="test-jar" and classifier is None:classifier="tests"
        if kind not in {"jar","maven-plugin","test-jar","bundle"}:raise ValueError("Unknown actual executable Maven artifact packaging")
        if (any(not part or part in (".","..") for part in group.split(".")) or
                any(value in (".","..") for value in (artifact,version,classifier) if value)):
            raise ValueError("Invalid Maven path coordinate")
        return group.replace(".","/")+"/"+artifact+"/"+version+"/"+artifact+"-"+version+("-"+classifier if classifier else "")+".jar"
    files=set()
    for realm,includes in realms.items():
        parsed=PLUGIN_REALM.fullmatch(realm)
        if not parsed or not isinstance(includes,list) or not includes or includes!=sorted(set(includes)):raise ValueError("Invalid actual Maven classrealm listing")
        g,a,v=parsed.groups();files.add(path(g,a,"maven-plugin",v))
        for coordinate in includes:
            if not INCLUDED.fullmatch(coordinate):raise ValueError("Invalid actual included Maven coordinate")
            parts=coordinate.split(":");g,a,t=parts[:3]
            files.add(path(g,a,t,parts[-1],parts[3] if len(parts)==5 else None))
    return sorted(files)


def surefire_report_set_digest(rows):
    return hashlib.sha256(json.dumps(rows,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()).hexdigest()


def validate_surefire_summary(value):
    if not isinstance(value,dict) or not isinstance(value.get("reports"),list) or not value["reports"]:
        raise ValueError("Missing actual current Surefire XML reports")
    rows=value["reports"];counts={};totals=dict.fromkeys(SUREFIRE_FIELDS,0)
    for row in rows:
        if not isinstance(row,dict):raise ValueError("Invalid current Surefire report row")
        name=row.get("suite","")
        if (not re.fullmatch(r"[A-Za-z0-9_.$+-]+",name) or row.get("file")!="TEST-"+name+".xml" or name in counts or
                not re.fullmatch(r"[0-9a-f]{64}",str(row.get("sha256"))) or type(row.get("bytes")) is not int or row["bytes"]<=0 or
                any(not isinstance(row.get(field),int) or isinstance(row.get(field),bool) or row[field]<0 for field in SUREFIRE_FIELDS)):
            raise ValueError("Invalid actual Surefire report identity or counts")
        counts[name]=row["tests"]
        for field in SUREFIRE_FIELDS:totals[field]+=row[field]
    if (not SUREFIRE_BASELINE.keys()<=counts.keys() or any(counts[name]<floor for name,floor in SUREFIRE_BASELINE.items()) or
            totals["failures"] or totals["errors"] or totals["skipped"] or value.get("totals")!=totals or
            value.get("reportSetSHA256")!=surefire_report_set_digest(rows)):
        raise ValueError("Current Surefire coverage, result counts or report-set identity differs")
    return value


def actual_surefire_summary(directory):
    if directory.is_symlink() or not directory.is_dir():raise ValueError("Missing actual current Surefire report directory")
    rows=[];totals=dict.fromkeys(SUREFIRE_FIELDS,0)
    for path in sorted(directory.glob("TEST-*.xml")):
        if path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(directory.resolve()) or path.stat().st_size>64*1024*1024:
            raise ValueError("Unexpected actual Surefire report file")
        # Read only the public tracked test-suite root counters. Preserve the
        # exact original byte fingerprint, never test XML system properties,
        # private environment or arbitrary test stdout in the evidence.
        try:
            with path.open("rb") as source:
                parser=ElementTree.iterparse(source,events=("start","end"));_,element=next(parser)
                if element.tag!="testsuite":raise ValueError("Unexpected current Surefire XML root")
                name=element.get("name","")
                if not all(re.fullmatch(r"[0-9]+",element.get(field,"")) for field in SUREFIRE_FIELDS):
                    raise ValueError("Missing exact current Surefire root counters")
                counts={field:int(element.get(field)) for field in SUREFIRE_FIELDS}
                physical_counts=dict.fromkeys(SUREFIRE_FIELDS,0)
                # Stream through the complete original XML to reject partial
                # reports and cross-check the actual testcase element counts.
                # Never collect properties, output text or arbitrary values.
                for event,elem in parser:
                    if event=="end":
                        if elem.tag=="testcase":
                            if any(elem.find(tag) is not None for tag in ("flakyFailure","flakyError","rerunFailure","rerunError")):
                                raise ValueError("Current Surefire report contains a retried failing testcase")
                            physical_counts["tests"]+=1
                            for tag,field in (("failure","failures"),("error","errors"),("skipped","skipped")):
                                if elem.find(tag) is not None:physical_counts[field]+=1
                        elem.clear()
                if physical_counts!=counts:raise ValueError("Actual Surefire testcase counts disagree with root counters")
        except (StopIteration,ElementTree.ParseError) as error:
            raise ValueError("Incomplete actual Surefire XML") from error
        rows.append({"suite":name,"file":path.name,"sha256":sha(path),"bytes":path.stat().st_size,**counts})
        for field in SUREFIRE_FIELDS:totals[field]+=counts[field]
    return validate_surefire_summary({"reports":rows,"totals":totals,"reportSetSHA256":surefire_report_set_digest(rows)})


def verify_realm_receipt(record,mode,artifact_lines):
    if record.get("pomSHA256")!=sha(MAVEN_POM):raise ValueError("Actual Maven realm belongs to another project POM")
    realms=record.get("actualPluginRealms",{});physical=record.get("actualPluginRealmJars",{})
    raw=record.get("actualDebugIdentity",{})
    verify_realm_contract(realms,mode)
    if mode=="verify":validate_surefire_summary(record.get("surefireEvidence"))
    elif "surefireEvidence" in record:raise ValueError("Non-verify mode cannot present old Surefire results")
    if (not re.fullmatch(r"[0-9a-f]{64}",str(raw.get("sha256"))) or not isinstance(raw.get("bytes"),int) or raw["bytes"]<=0 or
            set(maven_jars_for_realms(realms))!=set(physical)):
        raise ValueError("Incomplete actual Maven lifecycle/realm identity")
    inventory={}
    for line in artifact_lines:
        repo=record.get("repository", "")
        if not repo.startswith("/") or ".." in PurePosixPath(repo).parts:
            raise ValueError("Unbound actual Maven repository path")
        digest_value,sep,absolute=line.partition("  "+repo.rstrip("/")+"/")
        if not sep or not re.fullmatch(r"[0-9a-f]{64}",digest_value) or absolute in inventory:
            raise ValueError("Malformed actual Maven artifact fingerprint list")
        inventory[absolute]=digest_value
    if any(inventory.get(relative)!=identity for relative,identity in physical.items()):
        raise ValueError("Actual Maven included/plugin owner JAR differs from resolved physical inventory")
    return {"realms":len(realms),"physicalRealmJars":len(physical),"pomSHA256":record["pomSHA256"]}


def coordinate_set(record, spec, *, home, repository, mode):
    expected = {row["path"]:row["sha256"] for row in spec["jars"]}
    if (record.get("status") != "complete" or record.get("actualJarsBefore") != expected or record.get("actualJarsAfter") != expected
            or record.get("launcherAndNotices") != spec["launcherAndNotices"]
            or record.get("archive") != {"bytes":spec["bytes"], "sha256":spec["sha256"],"sha512":spec["sha512"]}
            or record.get("wrapperUrl") != spec["source"] or record.get("downloadUrl") != spec["canonicalSource"]
            or record.get("version") != spec["version"] or record.get("propertiesSHA256") != sha(PROPERTIES)
            or record.get("wrapperSHA256") != sha(WRAPPER) or record.get("specSHA256") != sha(SPEC)
            or record.get("mode") != mode or mode not in COMMANDS or record.get("commandExit") != 0
            or record.get("home") != str(home) or record.get("repository") != str(repository)
            or record.get("command") != ["./mvnw", "-Dmaven.repo.local="+str(repository), *COMMANDS[mode]]):
        raise ValueError("Actual Maven launcher receipt or source identity differs")
    checked_version(record["versionBefore"],home,spec)
    checked_version(record["versionAfter"],home,spec)
    return sorted({(row["package"],row["version"]) for row in spec["jars"]})


def fresh_verify_application(path=VERIFY_APPLICATION):
    # Never remove or reuse a pre-existing artifact. Controlled verify needs
    # this fixed path to be absent immediately before the original command.
    if (path.name!=VERIFY_APPLICATION.name or path.parent.name!=VERIFY_APPLICATION.parent.name or
            path.parent.is_symlink() or (path.parent.exists() and not path.parent.is_dir()) or
            path.is_symlink() or path.exists()):
        raise ValueError("Actual new verify cannot reuse a pre-existing or linked application JAR")


def actual_verify_application(path=VERIFY_APPLICATION):
    if (path.name!=VERIFY_APPLICATION.name or path.parent.name!=VERIFY_APPLICATION.parent.name or
            path.parent.is_symlink() or not path.parent.is_dir() or path.is_symlink() or not path.is_file() or
            not path.resolve().is_relative_to(path.parent.resolve())):
        raise ValueError("Missing actual verify application JAR")
    with path.open("rb") as source:
        before=os.fstat(source.fileno());size=0;hasher=hashlib.sha256()
        if not 0<before.st_size<=VERIFY_APPLICATION_MAX_BYTES:raise ValueError("Unexpected actual verify JAR size")
        for data in iter(lambda:source.read(1024*1024),b""):
            size+=len(data);hasher.update(data)
            if size>VERIFY_APPLICATION_MAX_BYTES:raise ValueError("Actual verify JAR exceeds review limit")
        after=os.fstat(source.fileno());current=path.stat()
        def identity(info):return info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns
        if not identity(before)==identity(after)==identity(current) or size!=after.st_size or path.is_symlink():
            raise ValueError("Actual verify application changed while reading")
    return {"path":VERIFY_APPLICATION.as_posix(),"bytes":size,"sha256":hasher.hexdigest()}


def validate_verify_application_receipt(record, mode):
    if (record.get("mode")!=mode or mode not in ("verify","resolve","package") or
            type(record.get("commandExit")) is not int or record["commandExit"]!=0):
        raise ValueError("Maven application evidence mode differs")
    if mode!="verify":
        if "actualVerifyApplication" in record:raise ValueError("Unexpected verify application evidence in another Maven mode")
        return None
    proof=record.get("actualVerifyApplication")
    if (not isinstance(proof,dict) or set(proof)!={"path","bytes","sha256"} or proof["path"]!=VERIFY_APPLICATION.as_posix() or
            type(proof["bytes"]) is not int or not 0<proof["bytes"]<=VERIFY_APPLICATION_MAX_BYTES or
            not isinstance(proof["sha256"],str) or not re.fullmatch(r"[a-f0-9]{64}",proof["sha256"])):
        raise ValueError("Missing exact application identity from successful verify command")
    return proof


def execute(work, mode):
    if sys.platform != "linux" or work.exists() or work.is_symlink():
        raise ValueError("Use a new private Linux build/CI Maven evidence directory")
    if mode=="verify":fresh_verify_application()
    spec = json.loads(SPEC.read_bytes())
    wrapper_properties(PROPERTIES, spec)
    work.mkdir(parents=True, exist_ok=False)
    user_home = work/"wrapper-home"
    home = wrapper_home(user_home, spec).resolve()
    archive = work/("apache-maven-"+spec["version"]+"-bin.zip")
    # A distinct private repository is the actual controlled build input, not
    # a developer/global or stale restored cache. Every resolved file is
    # retained and inventoried; the ordinary developer wrapper remains intact.
    repository=work/"repository"
    repository.mkdir(exist_ok=False)
    record = {"schema":1,"status":"incomplete","mode":mode,"version":spec["version"],"home":str(home),"repository":str(repository),
              "wrapperUrl":spec["source"],"downloadUrl":spec["canonicalSource"], "propertiesSHA256":sha(PROPERTIES),
              "wrapperSHA256":sha(WRAPPER),"specSHA256":sha(SPEC),
              "command":["./mvnw","-Dmaven.repo.local="+str(repository),*COMMANDS[mode]],"downloadEvents":[]}
    try:
        record["archive"] = fetch(archive,spec,record["downloadEvents"])
        record["actualJarsBefore"] = unpack(archive,home,spec)
        record["launcherAndNotices"] = launcher_and_notices(home,spec)
        environment=os.environ.copy()
        # Control only the wrapper distribution cache in this child. The
        # ordinary repository, settings and existing command are unchanged.
        environment["MAVEN_USER_HOME"]=str(user_home.resolve())
        for key in ("MVNW_REPOURL","MVNW_USERNAME","MVNW_PASSWORD","MVNW_VERBOSE"):
            environment.pop(key,None)
        def actual_version():
            raw=subprocess.check_output(["./mvnw","-B","-Dstyle.color=never","--version"],env=environment,encoding="utf8")
            checked_version(raw,home,spec)
            return raw
        record["versionBefore"] = actual_version()
        record["pomSHA256"]=sha(MAVEN_POM)
        if mode=="verify":
            if SUREFIRE_DIRECTORY.is_symlink() or (SUREFIRE_DIRECTORY.exists() and list(SUREFIRE_DIRECTORY.glob("TEST-*.xml"))):
                raise ValueError("Actual new verify cannot reuse pre-existing Surefire XML reports")
            fresh_verify_application()
        with TemporaryFile(mode="w+b",dir=work) as debug:
            result=subprocess.run(record["command"],env=environment,check=False,stdout=debug,stderr=subprocess.STDOUT)
            debug.flush();size=debug.tell();debug.seek(0)
            record["actualDebugIdentity"]={"bytes":size,"sha256":hashlib.file_digest(debug,"sha256").hexdigest()}
            record["commandExit"]=result.returncode
            debug.seek(0)
            # Retain only exact plugin classrealm original fields; full debug
            # settings and arbitrary environment values must not be exposed.
            if result.returncode:
                failures=set()
                for line in debug:
                    decoded=line.decode("utf8",errors="replace")
                    if decoded.startswith("[ERROR] "):
                        failed=re.match(r"\[ERROR\] Failed to execute goal ([A-Za-z0-9_.+-]+(?::[A-Za-z0-9_.+-]+){3})",decoded)
                        if failed:failures.add(failed.group(1))
                record["failedGoalCoordinates"]=sorted(failures)
                print("Actual Maven",mode,"failed with exit",result.returncode,"goal coordinates",sorted(failures),flush=True)
                raise SystemExit(result.returncode)
            if mode=="verify":record["actualVerifyApplication"]=actual_verify_application()
            record["actualPluginRealms"]=classrealm_projection((line.decode("utf8",errors="replace") for line in debug),mode)
        physical={}
        for relative in maven_jars_for_realms(record["actualPluginRealms"]):
            artifact=repository/relative
            if artifact.is_symlink() or not artifact.is_file() or not artifact.resolve().is_relative_to(repository.resolve()):
                raise ValueError("Missing actual Maven plugin realm library")
            physical[relative]=sha(artifact)
        record["actualPluginRealmJars"]=physical
        if mode=="verify":
            record["surefireEvidence"]=actual_surefire_summary(SUREFIRE_DIRECTORY)
            print("Actual Surefire",record["surefireEvidence"]["totals"],"suites",len(record["surefireEvidence"]["reports"]),flush=True)
        if sha(MAVEN_POM)!=record["pomSHA256"]:raise ValueError("Maven project POM changed during actual execution")
        print("Actual Maven",mode,"passed; measured plugin realms",len(record["actualPluginRealms"]),"physical JARs",len(physical),flush=True)
        record["versionAfter"]=actual_version()
        record["actualJarsAfter"]=launcher_jars(home,spec)
        if record["actualJarsAfter"]!=record["actualJarsBefore"] or launcher_and_notices(home,spec)!=record["launcherAndNotices"]:
            raise ValueError("Actual Maven launcher or legal files changed during the real lifecycle")
        application=validate_verify_application_receipt(record,mode)
        if mode=="verify" and application!=actual_verify_application():
            raise ValueError("Actual successful verify application changed before receipt completion")
        record["status"]="complete"
    finally:
        (work/"maven-tool.json").write_text(json.dumps(record,indent=2)+"\n",encoding="utf8")


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work",type=Path,required=True)
    parser.add_argument("--mode",choices=sorted(COMMANDS),required=True)
    args=parser.parse_args()
    execute(args.work.resolve(),args.mode)


if __name__=="__main__":main()
