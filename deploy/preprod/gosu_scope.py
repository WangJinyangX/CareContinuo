"""Narrow evidence of the actual copied Gosu ELF; no applicability waiver."""
import hashlib
import json
import re

FILES = ("gosu-compile-locks.sha256", "gosu-compile-binary.sha256", "gosu-compile-env.json",
         "gosu-compiled-packages.txt", "gosu-nm-status.txt", "gosu-nm.txt", "gosu-build-info")
# Go1.27.5 cfg.EnvFile() returns an empty filename when the configured
# GOENV is explicitly "off" (cfg.go L344-347, blob 78cbbb949e7c...).
# MkEnv reports that effective filename, not the raw variable (env.go
# L80/89, blob 3d72c368b088...). The actual Docker RUN independently
# requires GOENV=off before the build/list; never accept a config path.
ENV = {"CGO_ENABLED": "0", "GOAMD64": "v1", "GOARCH": "amd64", "GOOS": "linux",
       "GOTOOLCHAIN": "local", "GOENV": "", "GOWORK": "off", "GOFLAGS": "", "GOVERSION": "go1.27.5",
       "GOPROXY": "off", "GOSUMDB": "off"}
NORM = "vendor/golang.org/x/text/unicode/norm"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def proof(raw, *, source_locks, before, after, builder, final, build_info):
    if set(raw) != set(FILES) or any(not isinstance(v, bytes) or len(v) > 16 * 1024 * 1024 for v in raw.values()):
        raise ValueError("Missing or oversized actual Gosu evidence")
    if set(before) != {"."} or before != after or before["."][0] != "file" or len(before["."]) != 4 or before["."][3] is not True or before["."][1] <= 0:
        raise ValueError("Unbound copied Gosu ELF")
    binary_sha = before["."][2]
    if not re.fullmatch(r"[0-9a-f]{64}", binary_sha):
        raise ValueError("Invalid actual Gosu ELF fingerprint")
    if raw["gosu-compile-binary.sha256"] != (binary_sha + "  /gosu\n").encode():
        raise ValueError("Gosu compilation evidence does not match the actual copied executable")
    expected_locks = "".join(source_locks[k] + "  " + k + "\n" for k in ("go.mod", "go.sum")).encode()
    if raw["gosu-compile-locks.sha256"] != expected_locks:
        raise ValueError("Gosu actual build lock differs")
    def unique_fields(pairs):
        result={}
        for key,value in pairs:
            if key in result:raise ValueError("Unexpected duplicate Gosu environment field")
            result[key]=value
        return result
    if json.loads(raw["gosu-compile-env.json"],object_pairs_hook=unique_fields) != ENV:
        raise ValueError("Unexpected actual offline Gosu compile environment")
    lines = raw["gosu-compiled-packages.txt"].decode("ascii").splitlines()
    if (len(lines) < 3 or len(set(lines)) != len(lines) or lines[-1] != "github.com/tianon/gosu" or
            not {"github.com/tianon/gosu", "runtime", "github.com/moby/sys/user"} <= set(lines) or
            any(not re.fullmatch(r"[A-Za-z0-9._~+/-]+", v) for v in lines)):
        raise ValueError("Incomplete or ambiguous actual Gosu package graph")
    if raw["gosu-build-info"] != build_info:
        raise ValueError("Actual same-stage Gosu build-info differs")
    info = build_info.decode("utf-8").splitlines()
    if (not info or info[0] != "/gosu: go1.27.5" or
            not {"path\tgithub.com/tianon/gosu", "mod\tgithub.com/tianon/gosu\tv1.20.0"} <= {
                "\t".join(ln.split("\t")[1:4]) if ln.startswith("\tmod\t") else ln.strip() for ln in info[1:]}):
        raise ValueError("Actual Gosu build info differs from selected Go/product identity")
    expected_build = {"CGO_ENABLED": "0", "GOARCH": "amd64", "GOOS": "linux", "GOAMD64": "v1", "-trimpath": "true", "-buildmode": "exe", "-compiler": "gc",
                      "vcs": "git", "vcs.revision": "1.20", "vcs.modified": "false"}
    actual_build = {}
    for ln in info:
        if ln.startswith("\tbuild\t"):
            k,sep,v = ln.strip().removeprefix("build\t").partition("=")
            if not sep or k in actual_build:
                raise ValueError("Malformed actual Go build setting")
            actual_build[k] = v
    if any(actual_build.get(k) != v for k,v in expected_build.items()):
        raise ValueError("Actual Gosu build flags differ from recorded compilation")
    status = raw["gosu-nm-status.txt"].decode("ascii")
    if not re.fullmatch(r"(?:0|[1-9][0-9]{0,2})\n", status) or int(status) > 255:
        raise ValueError("Unexpected Go nm status")
    norm_packages = [v for v in lines if v == NORM or v.startswith(NORM + "/")]
    # This is the actual linux/amd64 ELF produced by Go 1.27.5. The
    # official cmd/internal/objfile/elf.go symbols() maps ELF sections to
    # T,R,B,D,U or unknown '?', lowercasing local symbols arithmetically
    # (thus local unknown is '_'). cmd/link/internal/ld/symtab.go
    # asmElfSym() emits the one absolute, zero-size STT_FILE "go.go".
    # cmd/nm/nm.go emits the exact %8x / %10d fields and an empty address
    # for uppercase U. Parse all known ELF text/data/undefined classes;
    # unknown section types are not executable-absence evidence except
    # the one official non-code file marker. No generic character waiver.
    names = []
    undefined_names = []
    text_names = set()
    file_marker_count = 0
    contents = raw["gosu-nm.txt"]
    verified_nm = int(status) == 0 and contents.endswith(b"\n") and b"\r" not in contents
    def norm_name(n):
        return NORM + "." in n or NORM + "/" in n or n == NORM
    if verified_nm:
        for line in contents.decode("utf-8", errors="strict").splitlines():
            undefined = re.fullmatch(r" {18}0 U (\S(?:.*\S)?)", line)
            if undefined:
                undefined_names.append(undefined[1])
                continue
            m = re.fullmatch(r" *([0-9a-f]+) +([0-9]+) ([TtRrBbDdUu?_]) (\S(?:.*\S)?)", line)
            if not m:
                verified_nm = False
                break
            address, size = int(m[1], 16), int(m[2])
            kind, name = m[3], m[4]
            if (address >= 2**64 or size >= 2**63 or
                    line != f"{address:8x} {size:10d} {kind} {name}" or
                    any(ord(c) < 32 or ord(c) == 127 for c in name)):
                verified_nm = False
                break
            if kind in ("?", "_"):
                if kind != "_" or address != 0 or size != 0 or name != "go.go" or file_marker_count:
                    verified_nm = False
                    break
                file_marker_count += 1
                continue
            if kind in ("U", "u"):
                # Only the canonical zero-address and zero-size local
                # undefined form can occur here. Uppercase U must have no
                # printed address; neither form can prove a norm reference
                # absent. Nonzero/other undefined shapes remain unknown.
                if kind != "u" or address != 0 or size != 0:
                    verified_nm = False
                    break
                undefined_names.append(name)
                continue
            if not size and norm_name(name):
                # A target name with no size is still an ambiguous target
                # reference, never evidence of target implementation absence.
                verified_nm = False
                break
            if size:
                names.append(name)
                if kind in ("T", "t"):
                    text_names.add(name)
        verified_nm = verified_nm and file_marker_count == 1 and {"main.main", "runtime.main"} <= text_names
    norm_symbols = [n for n in names if norm_name(n)] if verified_nm else []
    undefined_norm = [n for n in undefined_names if norm_name(n)] if verified_nm else []
    observed = bool(norm_packages or norm_symbols)
    state = ("actual-norm-observed" if observed else
             "unknown-norm-undefined-symbol" if undefined_norm else
             "not-observed-in-complete-graph-and-nm" if verified_nm else
             "unknown-nm-unavailable-or-ambiguous")
    return {"schema": 1, "goToolchain": ENV["GOVERSION"], "builderConfigDigest": builder["configDigest"],
            "builderOrderedDiffIDs": builder["layers"], "finalConfigDigest": final["configDigest"],
            "finalOrderedDiffIDs": final["layers"], "actualCopiedBinarySHA256": binary_sha,
            "sourceLockSHA256": source_locks, "buildInfoSHA256": sha(build_info),
            "captureSHA256": {k: sha(v) for k,v in raw.items()}, "actualCompileGraphPackages": len(lines),
            "actualNormPackageRows": len(norm_packages), "nmExit": int(status),
            "nmDefinedNonzeroSymbols": len(names) if verified_nm else None,
            "nmExactNormSymbols": len(norm_symbols) if verified_nm else None,
            "nmUndefinedSymbols": len(undefined_names) if verified_nm else None,
            "nmUndefinedNormSymbols": len(undefined_norm) if verified_nm else None, "state": state,
            "actualVulnerabilityDisposition": "not-assessed; independent formal-runtime scope review required",
            "scopeCompleteForCollection": verified_nm,
            "rawSymbolAndGraphBytes": "not exported; fixed digest/count only"}


def safe_projection(receipt):
    """Only the existing Gosu collector's bounded fixed state/counts."""
    states = {"actual-norm-observed", "unknown-norm-undefined-symbol",
              "not-observed-in-complete-graph-and-nm", "unknown-nm-unavailable-or-ambiguous"}
    fields = {"nmExit": 255, "actualCompileGraphPackages": 16 * 1024 * 1024,
              "actualNormPackageRows": 16 * 1024 * 1024, "nmDefinedNonzeroSymbols": 16 * 1024 * 1024,
              "nmExactNormSymbols": 16 * 1024 * 1024, "nmUndefinedSymbols": 16 * 1024 * 1024,
              "nmUndefinedNormSymbols": 16 * 1024 * 1024}
    if type(receipt) is not dict or type(receipt.get("state")) is not str or receipt["state"] not in states:
        return {"state": "unavailable", **dict.fromkeys(fields)}
    def safe_number(key, maximum):
        v = receipt.get(key)
        return v if type(v) is int and 0 <= v <= maximum else None
    return {"state": receipt["state"], **{k: safe_number(k, m) for k, m in fields.items()}}
