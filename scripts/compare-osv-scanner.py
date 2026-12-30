#!/usr/bin/env python3
"""Compare depfuse's advisory matching with OSV-Scanner's on the same data.

Both tools run offline on one OSV npm export, over:
  - every lockfile given with --lockfile, and
  - generated lockfiles holding the versions at the edges of every npm
    advisory's ranges (the fixed version, the one before it, a prerelease...).

Every difference is explained by a rule below or listed, and any listed
difference makes the script exit 1. It also checks each version depfuse
recommends: it must clear the advisory, and be the smallest one no advisory
affects, or say that there is none.

  FEEDS holds osv.zip kev.json epss.gz nuclei.json msf.json; the download
  commands are at the top of cmd/build-bundle/main.go.

  make build
  python3 scripts/compare-osv-scanner.py --feeds FEEDS --osv-scanner PATH

Every fifth package is checked by default (about a minute). --every 1 checks
all of them.
"""
import argparse, collections, concurrent.futures, gzip, json, os, re, shutil, subprocess, sys, tempfile, zipfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEPFUSE = os.path.join(REPO, "bin", "depfuse")
SEMVER = re.compile(r"^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$")


# --- a third, independent matcher, used to say which tool is right ---------

def key(version):
    version = version.lstrip("v=").split("+")[0]
    core, _, pre = version.partition("-")
    m = re.match(r"\d+(\.\d+){0,2}", core)
    if not m:
        return None
    nums = [int(x) for x in m.group().split(".")]
    nums += [0] * (3 - len(nums))
    if not pre:
        return (tuple(nums), 1, ())
    return (tuple(nums), 0, tuple((0, int(x), "") if x.isdigit() else (1, 0, x) for x in pre.split(".")))


def in_ranges(affected, version):
    k = key(version)
    for r in affected.get("ranges") or []:
        if r["type"] == "GIT":
            continue
        events = []
        for e in r["events"]:
            for kind, v in e.items():
                at = ((-1, 0, 0), 0, ()) if v == "0" else key(v)
                if at:
                    events.append((at, {"fixed": 0, "introduced": 1}.get(kind, 2), kind))
        on = False
        for at, _, kind in sorted(events):
            if kind == "introduced" and k >= at:
                on = True
            elif kind == "fixed" and k >= at or kind == "last_affected" and k > at:
                on = False
        if on:
            return True
    return False


def affects(affected, version):
    return version in (affected.get("versions") or []) or in_ranges(affected, version)


def closed_range(entries, version):
    """True when only an open range that the advisory itself bounds covers version."""
    for a in entries:
        if not affects(a, version):
            continue
        last = (a.get("database_specific") or {}).get("last_known_affected_version_range") or ""
        if not last.startswith("< ") or key(version) < key(last[2:]) or version in (a.get("versions") or []):
            return False
    return True


# --- inputs ----------------------------------------------------------------

def load_osv(path):
    advisories, by_package = {}, collections.defaultdict(lambda: collections.defaultdict(list))
    malware = collections.defaultdict(list)
    with zipfile.ZipFile(path) as z:
        for i, name in enumerate(sorted(n for n in z.namelist() if n.endswith(".json"))):
            d = json.loads(z.read(name))
            if d.get("withdrawn"):
                continue
            if name.startswith("MAL-"):
                for a in d.get("affected", []):
                    malware[a.get("package", {}).get("name")].append(a)
                if i % 200:
                    continue  # edge versions come from a sample: there are over 200,000
            advisories[d["id"]] = {d["id"], *(d.get("aliases") or [])}
            for a in d.get("affected", []):
                if a.get("package", {}).get("ecosystem") == "npm":
                    by_package[a["package"]["name"]][d["id"]].append(a)
    return advisories, by_package, malware


def edge_versions(entries):
    out = set()
    for a in entries:
        listed = a.get("versions") or []
        out.update(listed[:2] + listed[-2:])
        for r in a.get("ranges") or []:
            if r["type"] == "GIT":
                continue
            for e in r["events"]:
                for v in e.values():
                    if v == "0":
                        out.add("0.0.1")
                    if not SEMVER.match(v):
                        continue
                    x, y, z = (int(n) for n in re.split(r"[-+]", v)[0].split("."))
                    out.update([v, f"{x}.{y}.{z}-beta.1", f"{x}.{y}.{z + 1}", f"{x + 1}.0.0"])
                    if z: out.add(f"{x}.{y}.{z - 1}")
                    elif y: out.add(f"{x}.{y - 1}.999")
                    elif x: out.add(f"{x - 1}.999.999")
    return sorted(v for v in out if SEMVER.match(v))


def write_project(folder, versions):
    os.makedirs(folder)
    packages = {"": {"name": "edges", "version": "1.0.0"}}
    for i, (name, version) in enumerate(versions):
        packages[f"node_modules/h{i}/node_modules/{name}"] = {"version": version}
    for file, body in (("package.json", packages[""]),
                       ("package-lock.json", {"name": "edges", "version": "1.0.0", "lockfileVersion": 3, "packages": packages})):
        with open(os.path.join(folder, file), "w") as f:
            json.dump(body, f)
    return os.path.join(folder, "package-lock.json")


# --- running the tools -----------------------------------------------------

def run(tmp, scanner, lockfile):
    """Returns {(name, version): ids} and {(name, version): [finding]}."""
    env = {**os.environ, "OSV_SCALIBR_LOCAL_DB_CACHE_DIRECTORY": os.path.join(tmp, "db")}
    out = subprocess.run([scanner, "scan", "source", "--offline", "--all-packages", "--all-vulns", "--format", "json", "-L", lockfile],
                         env=env, capture_output=True)
    if not out.stdout.strip():
        return {}, {}, f"{lockfile}: OSV-Scanner found no packages"
    theirs = collections.defaultdict(set)
    for r in json.loads(out.stdout).get("results") or []:
        for p in r["packages"]:
            pv = (p["package"]["name"], p["package"]["version"])
            theirs[pv].update(v["id"] for v in p.get("vulnerabilities") or [])
    del out

    home = tempfile.mkdtemp(dir=tmp)  # a scan writes to its database
    shutil.copytree(os.path.join(tmp, "home", ".depfuse"), os.path.join(home, ".depfuse"))
    out = subprocess.run([DEPFUSE, "scan", os.path.dirname(lockfile), "--no-reach", "--format", "json"],
                         env={**os.environ, "HOME": home, "DEPFUSE_OFFLINE": "1"}, capture_output=True)
    shutil.rmtree(home)
    ours = collections.defaultdict(list)
    for f in json.loads(out.stdout)["findings"]:
        c = f["cve"]
        ours[(f["component"]["name"], f["component"]["version"])].append(
            (c["osvId"], {c["osvId"], *(c.get("aliases") or [])}, f.get("remediation") or {}))
    return theirs, ours, None


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--feeds", required=True)
    ap.add_argument("--osv-scanner", required=True)
    ap.add_argument("--lockfile", action="append", default=[], help="a real lockfile to compare as well (repeatable)")
    ap.add_argument("--every", type=int, default=5, help="check every Nth package with advisories (default 5)")
    ap.add_argument("--jobs", type=int, default=4)
    args = ap.parse_args()

    count, examples = collections.Counter(), collections.defaultdict(list)

    def problem(kind, detail):
        count[kind] += 1
        examples[kind].append(detail)

    with tempfile.TemporaryDirectory(prefix="depfuse-compare-") as tmp:
        osv = os.path.join(args.feeds, "osv.zip")
        os.makedirs(os.path.join(tmp, "db", "osv-scalibr", "npm"))
        shutil.copy(osv, os.path.join(tmp, "db", "osv-scalibr", "npm", "all.zip"))
        feeds = [x for flag, name in (("osv", "osv.zip"), ("kev", "kev.json"), ("epss", "epss.gz"), ("nuclei", "nuclei.json"), ("metasploit", "msf.json"))
                 for x in ("-" + flag, os.path.abspath(os.path.join(args.feeds, name)))]
        subprocess.run(["go", "run", "./cmd/build-bundle", *feeds, "-out", os.path.join(tmp, "dist")], cwd=REPO, check=True)
        os.makedirs(os.path.join(tmp, "home", ".depfuse"))
        with gzip.open(os.path.join(tmp, "dist", "intel-bundle.db.gz")) as src, open(os.path.join(tmp, "home", ".depfuse", "intel.db"), "wb") as dst:
            shutil.copyfileobj(src, dst)

        advisories, by_package, malware = load_osv(osv)

        clean_cache = {}

        def clean(name, version):
            """True when no advisory for the package affects version."""
            if (name, version) not in clean_cache:
                groups = [*by_package[name].values(), *([a] for a in malware.get(name, []))]
                clean_cache[name, version] = not any(any(affects(a, version) for a in g) and not closed_range(g, version) for g in groups)
            return clean_cache[name, version]

        def smallest_clean(name, version, minimal):
            """The smallest clean fixed version at or above minimal, or None."""
            fixes = {e["fixed"] for g in by_package[name].values() for a in g for r in a.get("ranges") or [] if r["type"] != "GIT"
                     for e in r["events"] if "fixed" in e and SEMVER.match(e["fixed"])}
            stable = "-" not in version and "-" not in minimal
            fixes = [v for v in fixes if key(v) >= key(minimal) and not (stable and "-" in v)]
            return next((v for v in sorted(fixes, key=key) if clean(name, v)), None)
        names = sorted(by_package)[::args.every]
        versions = [(n, v) for n in names for v in edge_versions([a for group in by_package[n].values() for a in group])]
        size = 1500
        projects = [os.path.abspath(p) for p in args.lockfile]
        projects += [write_project(os.path.join(tmp, f"edges{i // size}"), versions[i:i + size]) for i in range(0, len(versions), size)]
        print(f"{len(names)} packages, {len(versions)} versions, {len(args.lockfile)} real lockfiles")

        with concurrent.futures.ThreadPoolExecutor(args.jobs) as pool:
            for theirs, ours, note in pool.map(lambda p: run(tmp, args.osv_scanner, p), projects):
                if note:
                    print("skipped", note)
                for pv in set(theirs) | set(ours):
                    name, version = pv
                    ids = {i for i, _, _ in ours[pv]}
                    covered = set().union(*(a for _, a, _ in ours[pv])) if ours[pv] else set()
                    for i in theirs[pv]:
                        if i in ids:
                            count["both report"] += 1
                        elif i in covered or advisories.get(i, {i}) & covered:
                            count["both report (depfuse merges advisories for one CVE)"] += 1
                        elif closed_range(by_package[name][i], version):
                            count["OSV-Scanner only: later release line, outside the advisory's stated range"] += 1
                        else:
                            problem("MISSED by depfuse", (name, version, i))
                    for i in ids - theirs[pv]:
                        if any(not SEMVER.match(v) and key(v) == key(version) for a in by_package[name][i] for v in a.get("versions") or []):
                            count['depfuse only: advisory lists the version in short form ("12.0")'] += 1
                        else:
                            problem("depfuse only", (name, version, i))
                    for i, aliases, rem in ours[pv]:
                        fix = rem.get("fixVersion")
                        if not fix:
                            continue
                        want = smallest_clean(name, version, rem.get("minimalFixVersion") or fix)
                        if want and (key(want) != key(fix) or rem.get("fixAdvisories") != 0) or not want and not rem.get("fixAdvisories"):
                            problem("wrong clean version", (name, version, i, "recommended", fix, "left", rem.get("fixAdvisories"), "expected", want))
                        elif not want:
                            count["recommended fix: no clean version known, and it says so"] += 1
                        elif rem.get("minimalFixVersion"):
                            count["recommended fix: raised to a clean version"] += 1
                        else:
                            count["recommended fix: the smallest fix is clean"] += 1
                        # The finding's advisory and those merged into it. One that only
                        # starts at a later version is a different problem.
                        group = [g for j, g in by_package[name].items()
                                 if j == i or j in aliases and any(affects(a, version) for a in g)]
                        if any(any(affects(a, fix) for a in g) and not closed_range(g, fix) for g in group):
                            problem("recommended fix is still affected", (name, version, i, fix))
                        else:
                            count["recommended fix clears the advisory"] += 1

    for kind, n in sorted(count.items()):
        print(f"{n:8}  {kind}")
    for kind, list_ in examples.items():
        print(f"\n{kind}:")
        for x in list_[:20]:
            print("  ", *x)
    sys.exit(1 if examples else 0)


if __name__ == "__main__":
    main()
