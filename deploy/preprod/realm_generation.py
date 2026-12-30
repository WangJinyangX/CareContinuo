"""Metadata-only identity for the newly generated synthetic CI realm.

Never open or hash realm bytes here. Only the fixture writer owns its content.
The private witness is not a stage evidence member or an uploaded artifact.
"""
import hashlib
import json
import os
from pathlib import Path
import stat

WITNESS = ".realm-generation-identity.json"
REALM = "realm.json"
GENERATOR = "deploy/preprod/prepare.py"
HELPER = "deploy/preprod/realm_generation.py"
DESTINATION = "/opt/keycloak/data/import/care-realm.json"


def identity(st):
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size <= 0 or st.st_ino<=0:
        raise ValueError("Synthetic realm must be one nonempty ordinary file")
    return {"device":st.st_dev,"inode":st.st_ino,"mode":st.st_mode,"links":st.st_nlink,
            "bytes":st.st_size,"mtimeNs":st.st_mtime_ns,"ctimeNs":st.st_ctime_ns}


def source_identity(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def record(directory, created):
    """Same exclusive writer FD, and same path immediately after close."""
    if identity((directory/REALM).lstat()) != created:
        raise ValueError("Synthetic realm identity changed immediately after creation")
    public = Path(__file__).absolute().parent
    doc = {"schema":1,"generatedBasename":REALM,"fileIdentity":created,
           "generatorSHA256":source_identity(public/"prepare.py"),
           "identityHelperSHA256":source_identity(public/"realm_generation.py")}
    with (directory/WITNESS).open("x",encoding="utf8") as f:
        f.write(json.dumps(doc,sort_keys=True)+"\n")


def witness_matches(doc, actual, source_hashes):
    if (not isinstance(doc,dict) or type(doc.get("schema")) is not int or
            not isinstance(doc.get("fileIdentity"),dict) or
            any(type(v) is not int for v in doc["fileIdentity"].values())):
        return False
    return doc=={"schema":1,"generatedBasename":REALM,"fileIdentity":actual,
                 "generatorSHA256":source_hashes[GENERATOR],"identityHelperSHA256":source_hashes[HELPER]}


def current_ci_source(project, source_hashes):
    """Return the same fixed source and internal metadata tuple, or None.

    Hosted Linux only: descend via held dirfds and no-follow components.
    Never read realm contents. The private metadata witness comes from the
    exclusive generator FD; it is not a content attestation, and only the
    final exact mount boolean is retained in stage evidence.
    """
    project=Path(project).absolute()
    fixture=project/".local"/"preprod-ci"
    fds=[]
    try:
        if not hasattr(os,"O_DIRECTORY") or not hasattr(os,"O_NOFOLLOW"):
            return None
        dirs=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW
        root=os.open(project,dirs);fds.append(root)
        local=os.open(".local",dirs,dir_fd=root);fds.append(local)
        generated=os.open("preprod-ci",dirs,dir_fd=local);fds.append(generated)
        def directory_identity(st):
            if not stat.S_ISDIR(st.st_mode):raise ValueError("Invalid fixed fixture ancestor")
            return (st.st_dev,st.st_ino,stat.S_IMODE(st.st_mode))
        local_identity=directory_identity(os.fstat(local))
        generated_identity=directory_identity(os.fstat(generated))
        if generated_identity[2]!=0o700:
            return None
        def current(name):
            return identity(os.stat(name,dir_fd=generated,follow_symlinks=False))
        actual=current(REALM)
        first=current(WITNESS)
        if not 0<first["bytes"]<=4096:
            return None
        fd=os.open(WITNESS,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=generated)
        with os.fdopen(fd,"rb") as handle:
            if identity(os.fstat(handle.fileno()))!=first:
                return None
            raw=handle.read(4097)
            if len(raw)!=first["bytes"] or identity(os.fstat(handle.fileno()))!=first:
                return None
        doc=json.loads(raw)
        if raw!=(json.dumps(doc,sort_keys=True)+"\n").encode() or not witness_matches(doc,actual,source_hashes):
            return None
        if (current(WITNESS)!=first or current(REALM)!=actual or
                directory_identity(os.stat(".local",dir_fd=root,follow_symlinks=False))!=local_identity or
                directory_identity(os.stat("preprod-ci",dir_fd=local,follow_symlinks=False))!=generated_identity):
            return None
        if (source_identity(project/GENERATOR)!=source_hashes[GENERATOR] or
                source_identity(project/HELPER)!=source_hashes[HELPER]):
            return None
        return (fixture/REALM,local_identity,generated_identity,actual,first)
    except (OSError,ValueError,TypeError,KeyError,NotImplementedError):
        return None
    finally:
        for fd in reversed(fds):os.close(fd)



def exact_mount_template(source):
    """Docker prints ONLY a boolean for the complete one-mount roster.

    The expected absolute path is known from the fixed synthetic generator;
    an arbitrary actual mount Source is never returned or opened.
    """
    if source is None or not Path(source).is_absolute():
        return None
    wanted=json.dumps(str(source),ensure_ascii=True)
    target=json.dumps(DESTINATION)
    return ('{{if eq (len .Mounts) 1}}{{with index .Mounts 0}}{{and (eq .Type "bind") '
            '(eq .RW false) (eq .Destination '+target+') (eq .Source '+wanted+')}}{{end}}{{else}}false{{end}}')
