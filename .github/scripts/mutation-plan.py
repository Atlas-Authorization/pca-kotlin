#!/usr/bin/env python3
"""Cost-balanced shard plan for the Kotlin mutation workflow (PIT, one minion JVM per mutant).

There is no catch-all shard: every top-level class of every shipped source file belongs to exactly one slice. A slice is
  - several whole source files (packed next-fit in package order, so a slice's test packages stay few), or
  - ONE part of a file too costly for one job: the file's bytecode method names are binned by javap instruction count (mbin j/M) and,
    when that is still too much, its mutators are split by PIT mutator group (mut). Method bins and mutator groups partition the
    file's mutants, so the parts are independent shards (no combine step) and nothing is dropped, skipped or given a longer timeout.
Cost of a file = lines/1000 x rate, rate = mutation-costs.json (measured minutes per 1000 lines of a full run) or its default.
A slice must stay <= BUDGET estimated mutation minutes so the whole job (set-up, coverage phase, second passes) is under an hour.

Subcommands: gen, check, gen-matrix, pom, classes-check, selftest. Each fails loudly on input it does not understand.
  gen          --sdk=DIR --costs=FILE --out=FILE                  write the plan
  check        --sdk=DIR --costs=FILE --plan=FILE [--workflow=F]  every source class covered exactly once, no slice over budget, matrix = plan
  gen-matrix   --plan=FILE --workflow=FILE                        rewrite the shard matrices (one shard job per 256 rows), SHARDS and the job-name counts of the workflow
  pom          --plan=FILE --shard=N --pom=FILE --classes=DIR     point the pom's PIT block at slice N (run after test-compile)
  classes-check --plan=FILE --classes=DIR                         every compiled class under net/atlasauth/pca is in exactly one file's globs
"""
import json, math, os, re, subprocess, sys

P = "net.atlasauth.pca"
SRC_DIRS = ["src/main/kotlin", "guard-common", "pca-ktor/src/main/kotlin", "pca-spring/src/main/kotlin"]
BUDGET = 40.0          # estimated mutation minutes per job: about 20 more go to set-up, the coverage phase, the second passes and the report
MAX_MBINS = 48        # verifier.Pca alone is ~1700 est min (run 46336588616): 43 method bins
GROUPS = {1: [""], 2: ["nx", "cr"], 4: ["n", "c", "r", "x"]}
MATRIX_CHUNK = 256     # GitHub's limit of jobs per matrix: gen-matrix writes one shard job (shard, shard2, ...) per 256 rows
# the opt-in modules: their own pom and sources, one job each (est_min is the job time measured in run 46269731766; pca-natives is unmeasured)
MODULES = [("pca-pairing", "pairing,abe,bbs,aggsig", False, 43), ("pca-fhe-seal", "fhe", False, 8), ("pca-mpc-lwe-ot", "mpc.lwe", False, 6),
           ("pca-fndsa", "fndsa", False, 6), ("pca-wasm-chicory", "sandbox", False, 19), ("pca-ai-core", "ai", True, 8),
           ("pca-koog", "koog", True, 8), ("pca-langchain4j", "langchain4j", True, 8), ("pca-openai", "openai", True, 6),
           ("pca-zk", "zk", False, 8), ("pca-natives", "natives", False, 30)]
ALL = ["CONDITIONALS_BOUNDARY", "CONSTRUCTOR_CALLS", "EMPTY_RETURNS", "EXPERIMENTAL_ARGUMENT_PROPAGATION", "EXPERIMENTAL_BIG_DECIMAL",
       "EXPERIMENTAL_BIG_INTEGER", "EXPERIMENTAL_MEMBER_VARIABLE", "EXPERIMENTAL_NAKED_RECEIVER", "EXPERIMENTAL_SWITCH", "FALSE_RETURNS",
       "INCREMENTS", "INLINE_CONSTS", "INVERT_NEGS", "MATH", "NEGATE_CONDITIONALS", "NON_VOID_METHOD_CALLS", "NULL_RETURNS",
       "PRIMITIVE_RETURNS", "REMOVE_CONDITIONALS_EQUAL_ELSE", "REMOVE_CONDITIONALS_EQUAL_IF", "REMOVE_CONDITIONALS_ORDER_ELSE",
       "REMOVE_CONDITIONALS_ORDER_IF", "REMOVE_INCREMENTS", "REMOVE_SWITCH", "TRUE_RETURNS", "VOID_METHOD_CALLS"]
GRP = {"n": ["NON_VOID_METHOD_CALLS"],
       "c": ["NEGATE_CONDITIONALS", "CONDITIONALS_BOUNDARY", "EXPERIMENTAL_ARGUMENT_PROPAGATION", "EXPERIMENTAL_MEMBER_VARIABLE",
             "EXPERIMENTAL_NAKED_RECEIVER", "EXPERIMENTAL_SWITCH", "EXPERIMENTAL_BIG_DECIMAL", "EXPERIMENTAL_BIG_INTEGER"],
       "r": ["REMOVE_CONDITIONALS_EQUAL_IF", "REMOVE_CONDITIONALS_EQUAL_ELSE", "REMOVE_CONDITIONALS_ORDER_IF", "REMOVE_CONDITIONALS_ORDER_ELSE", "INLINE_CONSTS"]}
GRP["x"] = [m for m in ALL if not any(m in v for v in GRP.values())]
SHARE = {"n": 0.40, "c": 0.26, "r": 0.21, "x": 0.13}   # mutant share per group (the GoalSemantics split of the Java plan)

DECL = re.compile(r"^(?:(?:public|internal|private|protected|data|sealed|enum|open|abstract|final|annotation|value|inline|fun|inner|expect|actual|external)\s+)*"
                  r"(?:class|object|interface)\s+([A-Za-z_]\w*)", re.M)


def die(msg):
    print(f"::error::{msg}", flush=True)
    sys.exit(1)


def args(argv):
    out = {}
    for a in argv:
        if not a.startswith("--") or "=" not in a:
            die(f"bad argument {a!r} (want --name=value)")
        k, v = a[2:].split("=", 1)
        out[k] = v
    return out


def read(p):
    with open(p, encoding="utf-8") as f:
        return f.read()


def write(p, s):
    with open(p, "w", encoding="utf-8") as f:
        f.write(s)


def glob_re(g):
    # PIT's Glob: * -> .*, ? -> ., everything else literal
    return re.compile("^" + "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in g) + "$")


def xml(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def params(xs):
    return "".join(f"<param>{xml(x)}</param>" for x in xs)


def lpt(items, weight, bins):
    """Longest-processing-time binning: heaviest first, ties by name, into the lightest bin (ties: lowest index)."""
    out, load = [[] for _ in range(bins)], [0.0] * bins
    for it in sorted(items, key=lambda x: (-weight(x), x)):
        b = min(range(bins), key=lambda i: (load[i], i))
        out[b].append(it)
        load[b] += weight(it)
    return out, load


def sub1(pat, repl, s, what):
    s2, n = re.subn(pat, lambda m: repl, s, count=1, flags=re.S)
    if n != 1:
        die(f"{what} not found in pom.xml")
    return s2


# ---------------------------------------------------------------- sources -> files, classes, cost

def scan(sdk):
    """Every shipped Kotlin source: id 'package.File', its lines, the top-level class names it compiles to (declared types + the file facade)."""
    files, seen = {}, {}
    for d0 in SRC_DIRS:
        base = os.path.join(sdk, d0)
        for d, _, fs in os.walk(base):
            for f in sorted(fs):
                if not f.endswith(".kt"):
                    continue
                txt = read(os.path.join(d, f))
                pm = re.search(r"^\s*package\s+([\w.]+)", txt, re.M)
                if not pm or not pm.group(1).startswith(P + "."):
                    die(f"{os.path.join(d, f)}: no package under {P}")
                pkg = pm.group(1)[len(P) + 1:]
                stem = f[:-3]
                jn = re.search(r"^@file:JvmName\(\"(\w+)\"\)", txt, re.M)
                names = sorted(set(DECL.findall(txt)) | {jn.group(1) if jn else stem + "Kt"})
                fid = f"{pkg}.{stem}"
                if fid in files:
                    die(f"two source files with the id {fid}")
                for n in names:
                    if (pkg, n) in seen:
                        die(f"class {pkg}.{n} is declared in {seen[(pkg, n)]} and in {fid}")
                    seen[(pkg, n)] = fid
                files[fid] = {"pkg": pkg, "lines": txt.count("\n") + 1, "classes": [f"{pkg}.{n}" for n in names]}
    if len(files) < 100:
        die(f"only {len(files)} Kotlin sources under {sdk}: wrong --sdk")
    return files


def globs(classes):
    return [g for c in classes for g in (c, c + "$*")]


def rate_of(costs, fid):
    return float(costs["rates"].get(fid, costs["default_rate"]))


def est_of(files, costs, fid):
    if fid in costs.get("zero_mutant", []):
        return 0.0
    return files[fid]["lines"] / 1000.0 * rate_of(costs, fid)


def share(letters):
    return 1.0 if not letters else sum(SHARE[c] for c in letters)


def split_for(est, what):
    """Smallest (mbins, mutator groups) so the heaviest part is within BUDGET."""
    for m, g in sorted(((m, g) for m in range(1, MAX_MBINS + 1) for g in GROUPS), key=lambda t: (t[0] * t[1], t[0])):
        if est / m * max(share(x) for x in GROUPS[g]) <= BUDGET:
            return m, g
    die(f"{what}: estimated {est:.0f} min needs more than {MAX_MBINS * 4} parts; split the file or measure it")


def top(pkg):
    return pkg.split(".")[0]


def build(files, costs):
    slices, cur = [], []

    def flush():
        nonlocal cur
        if cur:
            fs = [f for f, _ in cur]
            slices.append({"label": fs[0] if len(fs) == 1 else f"{fs[0]} +{len(fs) - 1} more", "files": fs, "classes": globs(c for f in fs for c in files[f]["classes"]),
                           "tests": sorted({top(files[f]["pkg"]) for f in fs}), "est_min": round(sum(e for _, e in cur), 1)})
            cur = []

    zero = [f for f in sorted(files) if f in costs.get("zero_mutant", [])]
    for fid in sorted(files, key=lambda f: (files[f]["pkg"], f)):
        if fid in zero:
            continue
        est = est_of(files, costs, fid)
        m, g = split_for(est, fid)
        if m * g == 1:
            if cur and sum(e for _, e in cur) + est > BUDGET:
                flush()
            cur.append((fid, est))
            continue
        flush()
        for j in range(1, m + 1):
            for letters in GROUPS[g]:
                s = {"label": fid + (f" {j}/{m}" if m > 1 else "") + (f" [{letters}]" if letters else ""), "files": [fid], "classes": globs(files[fid]["classes"]),
                     "tests": [top(files[fid]["pkg"])], "est_min": round(est / m * share(letters), 1)}
                if m > 1:
                    s["mbin"] = f"{j}/{m}"
                if letters:
                    s["mut"] = letters
                slices.append(s)
    flush()
    # a source with no mutable code (an interface of abstract members) has no mutant for PIT: it rides in the lightest whole-file slice of
    # its own test package instead of a slice of its own, whose job would end with no report
    for fid in zero:
        host = [s for s in slices if "mbin" not in s and "mut" not in s and s["tests"] == [top(files[fid]["pkg"])]]
        if not host:
            die(f"{fid} has no mutants and no whole-file slice of its test package to ride in")
        h = min(host, key=lambda s: s["est_min"])
        h["files"] = sorted(h["files"] + [fid])
        h["classes"] = globs(c for f in h["files"] for c in files[f]["classes"])
        h["label"] = h["files"][0] if len(h["files"]) == 1 else f"{h['files'][0]} +{len(h['files']) - 1} more"
    for mod, pk, gradle, est in MODULES:
        s = {"label": mod, "module": mod, "pkgs": pk, "est_min": est}
        if gradle:
            s["gradle"] = True
        slices.append(s)
    return slices


ABOUT = ("Kotlin mutation plan: one entry per shard (the shard number is the 1-based position). Generated by mutation-plan.py gen from the sources and "
         "mutation-costs.json; every top-level class of every shipped source file is in exactly one slice (no catch-all shard), est_min <= %d. A slice "
         "with mbin runs the methods of bin j of M (javap instruction-count bins of the file's bytecode method names); one with mut runs only that "
         "mutator group (n / c / r / x); both partition the file's mutants, so the parts are independent shards. v2: 28 shard jobs were cancelled at "
         "the 60-minute limit in run 46336588616 (the 0.6 classes have about 2.4 mutants a line, not the planned 0.25, and mpc and verifier.Pca run 2 to "
         "6 mutants a minute): the rates of their files are raised in mutation-costs.json from the measured progress of each cancelled job, "
         "MAX_MBINS is 48 (verifier.Pca needs 43 bins), and the matrix is written as one shard job per 256 rows (shard, shard2, ...). v3: 28 shard jobs were cancelled "
         "again in run 46451521441, so the rates of their files are raised from the measured progress and the sources with no mutants ride in another slice." % BUDGET)


def cmd_gen(a):
    files, costs = scan(a["sdk"]), json.loads(read(a["costs"]))
    sl = build(files, costs)
    write(a["out"], json.dumps({"package": P, "about": ABOUT, "budget_min": BUDGET, "slices": sl}, indent=1) + "\n")
    print(f"{len(files)} files, {sum(f['lines'] for f in files.values())} lines -> {len(sl)} shards (max {max(s['est_min'] for s in sl if 'files' in s)} est min)")


# ---------------------------------------------------------------- check

def matrix_in_workflow(text):
    got = []
    for m in re.finditer(r"^          - \{ shard: (\d+),(.*)\}\s*$", text, flags=re.M):
        mo = re.search(r"\bmodule: ([\w-]+)", m.group(2))
        got.append((int(m.group(1)), mo.group(1) if mo else ""))
    return got


def check_plan(files, costs, plan):
    errs, sl = [], plan["slices"]
    parts = {}
    for k, s in enumerate(sl, 1):
        if s.get("module"):
            if s["est_min"] >= 60:
                errs.append(f"shard {k} ({s['label']}): est {s['est_min']} min is not under an hour")
            continue
        for f in s["files"]:
            if f not in files:
                errs.append(f"shard {k}: {f} is not a source file any more (regenerate the plan)")
                continue
            if s["classes"] != globs(c for ff in s["files"] for c in files[ff]["classes"]):
                errs.append(f"shard {k}: the class globs of {f} are stale (regenerate the plan)")
            parts.setdefault(f, []).append((s.get("mbin", ""), s.get("mut", ""), len(s["files"])))
        # the budget is re-estimated from the CURRENT sources and costs, not read from the plan
        e = sum(est_of(files, costs, f) for f in s["files"] if f in files)
        e = e / (int(s["mbin"].split("/")[1]) if s.get("mbin") else 1) * share(s.get("mut", ""))
        if e > BUDGET + 1e-6:
            errs.append(f"shard {k} ({s['label']}): est {e:.1f} min is over the {BUDGET:.0f} min budget")
    for f in files:
        got = parts.get(f)
        if not got:
            errs.append(f"{f}: in no slice")
            continue
        if len(got) == 1 and got[0][:2] == ("", ""):
            continue
        if any(n != 1 for _, _, n in got):
            errs.append(f"{f}: split in parts and also packed with other files")
            continue
        m = {int(b.split("/")[1]) for b, _, _ in got if b} or {1}
        letters = sorted(x for _, x, _ in got)
        want_m = list(range(1, max(m) + 1))
        have_m = sorted({int(b.split("/")[0]) for b, _, _ in got if b} or {1})
        gset = [GROUPS[g] for g in GROUPS if sorted(GROUPS[g]) == sorted(set(letters))]
        if len(m) != 1 or have_m != want_m or not gset or len(got) != max(m) * len(gset[0]) or len(set(got)) != len(got):
            errs.append(f"{f}: its parts {sorted(got)} do not partition the file exactly once")
    return errs


def cmd_check(a):
    files, costs, plan = scan(a["sdk"]), json.loads(read(a["costs"])), json.loads(read(a["plan"]))
    errs = check_plan(files, costs, plan)
    if a.get("workflow"):
        wf = read(a["workflow"])
        got = sorted(matrix_in_workflow(wf))
        want = sorted((k, s.get("module", "")) for k, s in enumerate(plan["slices"], 1))
        if got != want:
            errs.append(f"the shard matrix does not match the plan ({len(set(want) - set(got))} missing, {len(set(got) - set(want))} extra): run gen-matrix")
        n = re.search(r"^  SHARDS: '(\d+)'", wf, flags=re.M)
        if not n or int(n.group(1)) != len(plan["slices"]):
            errs.append(f"SHARDS is {n.group(1) if n else 'missing'}, the plan has {len(plan['slices'])}")
    for e in errs[:60]:
        print(f"::error::{e}")
    if errs:
        sys.exit(1)
    print(f"plan ok: {len(files)} source files, {len(plan['slices'])} shards, each file exactly once, every slice within {BUDGET:.0f} est min")


def job_blocks(lines):
    starts = [i for i, l in enumerate(lines) if re.match(r"^  [A-Za-z0-9_-]+:\s*$", l)]
    return {lines[s].strip()[:-1]: (s, (starts[n + 1] if n + 1 < len(starts) else len(lines))) for n, s in enumerate(starts)}


def cmd_gen_matrix(a):
    plan = json.loads(read(a["plan"]))
    lines = read(a["workflow"]).split("\n")
    blocks = job_blocks(lines)
    old = sorted((n for n in blocks if re.fullmatch(r"shard\d*", n)), key=lambda n: int(n[5:] or 1))
    s0, e0 = blocks["shard"]
    tpl = lines[s0:e0]
    while tpl and (tpl[-1].strip() == "" or tpl[-1].startswith("  #")):
        tpl.pop()
    inc = next(i for i, l in enumerate(tpl) if l.strip() == "include:")
    body = next(i for i in range(inc + 1, len(tpl)) if not tpl[i].startswith("          "))
    head, tail = tpl[:inc + 1], tpl[body:]
    rows = []
    for k, s in enumerate(plan["slices"], 1):
        x = f", module: {s['module']}, pkgs: '{s['pkgs']}'" + (", gradle: true" if s.get("gradle") else "") if s.get("module") else ""
        rows.append("          - { shard: %d, label: '%s'%s }" % (k, s["label"].replace("'", "''"), x))
    chunks = [rows[i:i + MATRIX_CHUNK] for i in range(0, len(rows), MATRIX_CHUNK)]
    names = ["shard" if n == 0 else f"shard{n + 1}" for n in range(len(chunks))]
    par = max(1, 24 // len(chunks))   # about 24 runners per repo in all, however many shard jobs there are
    gen = []
    for n, ch in enumerate(chunks):
        h = [re.sub(r"max-parallel: \d+", f"max-parallel: {par}", l) for l in head]
        h[0] = f"  {names[n]}:"
        gen += h + [f"          # generated by .github/scripts/mutation-plan.py gen-matrix from mutation-plan.json (matrix {n + 1} of {len(chunks)}); label is for the job name only"] + ch + tail + [""]
    first, last = blocks[old[0]][0], blocks[old[-1]][1]
    keep = []
    j = last - 1
    while j > first and (lines[j].strip() == "" or lines[j].startswith("  #")):
        keep.insert(0, lines[j])
        j -= 1
    txt = "\n".join(lines[:first] + gen + [l for l in keep if l.strip()] + lines[last:])
    txt, n0 = re.subn(r"\bshard(?:, shard\d+)*(?=, winshard)", ", ".join(names), txt)
    txt, n1 = re.subn(r"^  SHARDS: '\d+'", f"  SHARDS: '{len(rows)}'", txt, count=1, flags=re.M)
    txt, n2 = re.subn(r"(name: shard \$\{\{ matrix\.shard \}\}/)\d+", lambda m: m.group(1) + str(len(rows)), txt)
    if n0 < 1 or n1 != 1 or n2 != len(chunks):
        die("SHARDS, the shard job names or the needs lists not found in the workflow")
    write(a["workflow"], txt)
    print(f"{len(rows)} matrix rows in {len(chunks)} shard job(s): {', '.join(names)}")


# ---------------------------------------------------------------- the shard's pom

def in_slice(cls, inc):
    return any(g.match(cls) for g in inc)


def javap_weights(text):
    w, cur, simple = {}, None, None
    for ln in text.split("\n"):
        mc = re.match(r"^(?:[\w.$]+\s+)*(?:class|interface|enum|record)\s+([\w.$]+)", ln)
        if mc and not ln.startswith(" "):
            simple, cur = mc.group(1).split(".")[-1], None
            continue
        if ln.startswith("  ") and not ln.startswith("   ") and ln.rstrip().endswith(";"):
            s = ln.strip()
            if s.startswith("static {}"):
                cur = "<clinit>"
            elif "(" in s:
                nm = s.split("(", 1)[0].split()[-1].split(".")[-1]
                cur = "<init>" if simple and (nm == simple or nm == simple.split("$")[-1]) else nm
            else:
                cur = None  # a field
            if cur:
                w.setdefault(cur, 0)
            continue
        if cur and re.match(r"^\s+\d+: \w", ln):
            w[cur] += 1
    if not w:
        die("javap printed no method")
    return w


def compiled(classes_dir):
    base = os.path.join(classes_dir, *P.split("."))
    out = []
    for d, _, fs in os.walk(base):
        for f in fs:
            if f.endswith(".class"):
                out.append(os.path.relpath(os.path.join(d, f[:-6]), classes_dir).replace(os.sep, "."))
    return sorted(out)


def javap_methods(classes_dir, inc):
    names = [c for c in compiled(classes_dir) if in_slice(c, inc)]
    if not names:
        die(f"no class file of the slice under {classes_dir}")
    out = subprocess.run(["javap", "-p", "-c", "-cp", classes_dir] + names, capture_output=True, text=True)
    if out.returncode != 0:
        die(f"javap failed: {out.stderr[:400]}")
    return javap_weights(out.stdout)


def cmd_pom(a):
    plan = json.loads(read(a["plan"]))
    k = int(a["shard"])
    sl = plan["slices"][k - 1]
    if sl.get("module"):
        die(f"shard {k} is a module shard: it has its own pom step")
    pom = read(a["pom"])
    if "<excludedMethods>" in pom or "<excludedClasses>" in pom:
        die("the pom already sets excludedMethods / excludedClasses")
    pom = sub1(r"<targetClasses>.*?</targetClasses>", "<targetClasses>" + params(P + "." + g for g in sl["classes"]) + "</targetClasses>", pom, "targetClasses")
    tests = params(f"{P}.{t}.*" for t in sl["tests"])
    if os.environ.get("PCA_OOM_CONTROL") == "1":
        tests = params([f"{P}.verifier.Kill06OomControlTest"])
    pom = sub1(r"<targetTests>.*?</targetTests>", f"<targetTests>{tests}</targetTests>", pom, "targetTests")
    if sl.get("mut"):
        ms = [m for g in sl["mut"] for m in GRP[g]]
        pom = sub1(r"<mutators>.*?</mutators>", "<mutators>" + "".join(f"<mutator>{m}</mutator>" for m in ms) + "</mutators>", pom, "mutators")
    if sl.get("mbin"):
        j, m = (int(x) for x in sl["mbin"].split("/"))
        w = javap_methods(a["classes"], [glob_re(P + "." + g) for g in sl["classes"]])
        names = sorted(w)
        bins, load = lpt(names, lambda n: w[n] + 1, m)
        ex = sorted(set(names) - set(bins[j - 1]))
        print(f"method bin {j}/{m}: {len(bins[j-1])} of {len(names)} method name(s), {int(load[j-1])} of {int(sum(load))} instructions: {', '.join(sorted(bins[j-1]))[:500]}")
        if max(load) > 0.6 * sum(load) and m > 1:
            print(f"::warning::one method name holds {int(max(load))} of {int(sum(load))} instructions: the bins cannot balance (a mutator split of this file would)")
        if ex:
            pom = pom.replace("</targetClasses>", "</targetClasses><excludedMethods>" + params(ex) + "</excludedMethods>", 1)
    write(a["pom"], pom)
    print(f"shard {k}: {sl['label']} ({len(sl['classes'])} class globs, tests {','.join(sl['tests'])}, est {sl['est_min']} min)")


def class_owners(files, classes):
    """class -> the source files whose own globs match it (each file's globs, never a whole slice's: a slice may pack several files)."""
    gl = {f: [glob_re(P + "." + g) for g in globs(v["classes"])] for f, v in files.items()}
    return {c: sorted(f for f, g in gl.items() if any(x.match(c) for x in g)) for c in classes}


def cmd_classes_check(a):
    files, plan = scan(a["sdk"]), json.loads(read(a["plan"]))
    cls = compiled(a["classes"])
    if not cls:
        die(f"no class file under {a['classes']}")
    planned = {f for s in plan["slices"] for f in s.get("files", [])}
    bad = []
    for c, who in class_owners(files, cls).items():
        if not who:
            bad.append(f"{c}: declared by no source file")
        elif len(who) > 1:
            bad.append(f"{c}: owned by several source files {who}")
        elif who[0] not in planned:
            bad.append(f"{c}: its file {who[0]} is in no slice")
    for b in bad[:40]:
        print(f"::error::{b}")
    if bad:
        sys.exit(1)
    print(f"classes-check: {len(cls)} compiled classes, each owned by exactly one source file that is in a slice")


# ---------------------------------------------------------------- self-test

def selftest():
    assert DECL.findall("package a\n\nsealed class A\nprivate data class B(val x: Int)\nfun interface C { }\n    class Nested\nobject D\nenum class E { X }\nannotation class F\n") == list("ABCDEF")
    assert split_for(30, "x") == (1, 1) and split_for(90, "x") == (3, 1) and split_for(60, "x")[0] * split_for(60, "x")[1] == 2
    m, g = split_for(600, "x")
    assert 600 / m * max(share(x) for x in GROUPS[g]) <= BUDGET
    b, l = lpt(["a", "b", "c", "d"], {"a": 5, "b": 4, "c": 3, "d": 3}.get, 2)
    assert sorted(sum(b, [])) == ["a", "b", "c", "d"] and l == [8, 7]
    assert abs(sum(SHARE.values()) - 1) < 1e-9 and sorted(sum(GRP.values(), [])) == sorted(ALL)
    jp = ("Compiled from \"Json.kt\"\npublic final class net.atlasauth.pca.verifier.Json {\n  private net.atlasauth.pca.verifier.Json();\n    Code:\n       0: aload_0\n"
          "       1: return\n  public static final java.lang.Object parse(java.lang.String);\n    Code:\n       0: aload_0\n       1: areturn\n  static {};\n    Code:\n       0: iconst_1\n}\n")
    assert javap_weights(jp) == {"<init>": 2, "parse": 2, "<clinit>": 1}, javap_weights(jp)
    files = {f"p.F{i}": {"pkg": "p", "lines": 1000 * (i + 1), "classes": [f"p.F{i}"]} for i in range(5)}
    costs = {"default_rate": 40, "rates": {}}
    plan = {"slices": build(files, costs)}
    assert check_plan(files, costs, plan) == [], check_plan(files, costs, plan)
    assert any("in no slice" in e for e in check_plan({**files, "p.New": {"pkg": "p", "lines": 10, "classes": ["p.New"]}}, costs, plan))
    dropped = {"slices": [s for s in plan["slices"][:-len(MODULES)] if not (s.get("mbin") == "1/3" and s["files"] == ["p.F2"])] + plan["slices"][-len(MODULES):]}
    assert any("partition" in e or "in no slice" in e for e in check_plan(files, costs, dropped)), "a missing part went unnoticed"
    assert glob_re(P + ".verifier.Pca$*").match(P + ".verifier.Pca$Foo") and not glob_re(P + ".verifier.Pca").match(P + ".verifier.PcaCore")
    # a slice that packs several files must not make them co-owners of each other's classes
    q = lambda *xs: [P + "." + x for x in xs]
    own = class_owners(files, q("p.F0", "p.F1$Inner", "p.F1Kt", "p.Nope"))
    assert own == dict(zip(q("p.F0", "p.F1$Inner", "p.F1Kt", "p.Nope"), [["p.F0"], ["p.F1"], [], []])), own
    dup = {**files, "p.Dup": {"pkg": "p", "lines": 1, "classes": ["p.F0"]}}
    assert class_owners(dup, q("p.F0")) == {P + ".p.F0": ["p.Dup", "p.F0"]}
    # a source without mutable code rides in a whole-file slice of its test package and is never a slice of its own
    zf = {"p.A": {"pkg": "p", "lines": 100, "classes": ["p.A"]}, "p.Z": {"pkg": "p", "lines": 10, "classes": ["p.Z"]}}
    zc = {"default_rate": 40, "rates": {}, "zero_mutant": ["p.Z"]}
    zs = [x for x in build(zf, zc) if "files" in x]
    assert len(zs) == 1 and zs[0]["files"] == ["p.A", "p.Z"] and zs[0]["est_min"] == 4.0, zs
    assert check_plan(zf, zc, {"slices": build(zf, zc)}) == []
    print("mutation-plan selftest: ok")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        die("usage: mutation-plan.py <gen|check|gen-matrix|pom|classes-check|selftest> --name=value ...")
    cmd, a = sys.argv[1], args(sys.argv[2:])
    {"gen": cmd_gen, "check": cmd_check, "gen-matrix": cmd_gen_matrix, "pom": cmd_pom, "classes-check": cmd_classes_check,
     "selftest": lambda _: selftest()}.get(cmd, lambda _: die(f"unknown command {cmd}"))(a)
