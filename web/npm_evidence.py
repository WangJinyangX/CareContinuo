"""Reconcile an actual npm logical tree with its exact lock and platform.

Absent entries are admitted only when the corresponding locked relationship
proves an inapplicable optional platform, or an optional peer was not selected.
The complete declared lock and actual selected package sets remain separate.
"""
from pathlib import PurePosixPath
import re

def relationship(row, root=False):
    normal = dict(row.get("dependencies", {}))
    if root:
        normal.update(row.get("devDependencies", {}))
    optional = row.get("optionalDependencies", {})
    peer = row.get("peerDependencies", {})
    meta = row.get("peerDependenciesMeta", {})
    result = {}
    for name, version in peer.items():
        result[name] = ("optional-peer" if meta.get(name, {}).get("optional") is True else "required-peer", version)
    result.update({name: ("required", version) for name, version in normal.items()})
    result.update({name: ("optional", version) for name, version in optional.items()})
    if any(not isinstance(v, str) or not v for _, v in result.values()):
        raise ValueError("Invalid locked dependency requirement")
    return result

def permits(value, allowed):
    # npm's package.json platform lists allow positive names, negations and
    # the singleton wildcard 'any'. Explicit negatives take precedence.
    if not isinstance(allowed, list) or not allowed or not all(isinstance(x,str) and x for x in allowed):
        raise ValueError("Invalid locked platform constraint")
    if value is None:raise ValueError("Actual npm platform dimension missing")
    if allowed == ["any"]:return True
    if "!"+value in allowed:return False
    return value in allowed or all(x.startswith("!") for x in allowed)

def incompatible(row, platform):
    return [kind for kind in ("os", "cpu", "libc")
            if kind in row and not permits(platform.get(kind), row[kind])]

def module_name(path):
    if not path or not path.startswith("node_modules/") or ".." in PurePosixPath(path).parts or "\\" in path:
        raise ValueError("Invalid npm lock package path")
    name=path.rsplit("node_modules/",1)[1]
    if not re.fullmatch(r"(?:@[^/]+/)?[^/]+",name):raise ValueError("Invalid npm lock package name")
    return name

def graph_plan(lock,platform):
    if lock.get("lockfileVersion")!=3 or not isinstance(lock.get("packages"),dict) or "" not in lock["packages"]:
        raise ValueError("Expected complete npm v3 package lock")
    if platform.get("os")!="linux" or platform.get("cpu")!="x64" or platform.get("libc") not in ("musl","glibc"):
        raise ValueError("Build and CI npm platform must be actually identified as linux/x64 musl or glibc")
    packages=lock["packages"]
    root=packages[""]
    for path,row in packages.items():
        if path:
            module_name(path)
            if not isinstance(row,dict) or row.get("link") or not isinstance(row.get("version"),str) or not row["version"]:
                raise ValueError("Unbound locked package identity")

    def resolve(parent,name):
        if not re.fullmatch(r"(?:@[^/]+/)?[^/]+",name):raise ValueError("Malformed dependency name")
        scope=parent
        while True:
            candidate=(scope+"/" if scope else "")+"node_modules/"+name
            if candidate in packages:return candidate
            if not scope:return None
            scope=scope.rsplit("/node_modules/",1)[0] if "/node_modules/" in scope else ""

    def classify(parent,name,edge):
        kind, requirement=edge
        target=resolve(parent,name)
        if target is None:
            if kind=="optional-peer":
                return None,{"reason":"optional-peer-not-selected","parent":parent,"name":name,"requirement":requirement}
            raise ValueError("Locked dependency is missing: "+parent+" -> "+name)
        locked=packages[target]
        excluded=incompatible(locked,platform)
        if excluded:
            if kind not in ("optional","optional-peer") or locked.get("optional") is not True:
                raise ValueError("Required/selected lock dependency is platform-incompatible")
            return None,{"reason":"optional-platform-not-applicable","parent":parent,"name":name,
                         "requirement":requirement,"path":target,"version":locked["version"],"mismatch":excluded,
                         "platformConstraints":{k:locked[k] for k in ("os","cpu","libc") if k in locked}}
        return target,None

    # Reconstruct the entire selected lock graph. An omitted required edge is
    # rejected even when npm's logical tree omits repeated/deduplicated children.
    expected=set(); graph_exclusions=[]; excluded_roots=set()
    def select(path):
        if path in expected:return
        expected.add(path)
        for name,edge in relationship(packages[path],path=="").items():
            target,exclusion=classify(path,name,edge)
            if exclusion:
                graph_exclusions.append(exclusion)
                if exclusion.get("path"):excluded_roots.add(exclusion["path"])
            else:select(target)
    select("")

    # Optional transitive descendants not installed because the entire locked
    # branch is excluded must be reachable from a proven incompatible parent.
    inactive=set()
    def descend(path):
        if path in expected or path in inactive:return
        if packages[path].get("optional") is not True:raise ValueError("Unselected nonoptional package")
        inactive.add(path)
        for name in relationship(packages[path]):
            child=resolve(path,name)
            if child:descend(child)
    for path in excluded_roots:descend(path)
    if set(packages)-expected!=inactive:
        raise ValueError("Unexplained unselected lock packages")

    def coordinates(paths):
        return sorted({(packages[p].get("name") or module_name(p),packages[p]["version"])
                       for p in paths if p})
    plan={"platform":{k:platform[k] for k in ("os","cpu","libc")},
          "actualPackages":coordinates(expected),"declaredLockPackages":coordinates(packages),
          "actualPaths":sorted(expected-{""}),"declaredOnlyPaths":sorted(inactive),
          "selectedGraphExclusions":graph_exclusions}
    return plan,classify

def reconcile(tree,lock,platform):
    plan,classify=graph_plan(lock,platform);packages=lock["packages"];root=packages[""]
    if tree.get("problems") or tree.get("invalid") or tree.get("missing") or tree.get("extraneous") or tree.get("name")!=root.get("name") or tree.get("version")!=root.get("version"):
        raise ValueError("npm root is incomplete or does not match lock")
    expected=set(plan["actualPaths"])|{""}
    # Verify *actual* tree occurrences. Do not transform an invalid/missing
    # required package into an optional one merely because a lock says optional.
    present={""}; npm_omissions=[]; actual_entries=0
    def walk(node,parent):
        nonlocal actual_entries
        dependencies=node.get("dependencies",{})
        if not isinstance(dependencies,dict) or node.get("problems") or node.get("invalid") or node.get("extraneous") or node.get("missing"):
            raise ValueError("Incomplete actual npm dependency tree")
        edges=relationship(packages[parent],parent=="")
        for name,child in dependencies.items():
            if not isinstance(child,dict) or name not in edges or child.get("invalid") or child.get("extraneous") or child.get("problems"):
                raise ValueError("Unbound or invalid actual npm dependency")
            target,exclusion=classify(parent,name,edges[name])
            if child.get("missing") or not child.get("version"):
                if not exclusion or child.get("version") or child.get("dependencies"):
                    raise ValueError("Actual npm tree lacks required/applicable package: "+parent+" -> "+name)
                npm_omissions.append(exclusion)
            else:
                if target is None or child["version"]!=packages[target]["version"]:
                    raise ValueError("Actual installed npm identity differs from selected lock")
                present.add(target);actual_entries+=1
                walk(child,target)
    walk(tree,"")
    if expected!=present:
        raise ValueError("Actual npm tree and selected lock coverage differ: "+",".join(sorted(expected-present)))


    return {**plan,"actualLogicalEntries":actual_entries,"logicalOmissions":npm_omissions}
