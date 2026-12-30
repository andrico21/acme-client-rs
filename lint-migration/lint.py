"""Helper for LINT-MIGRATION.md: open|list|fix|save-help|imports|names|docs|check."""
import concurrent.futures, collections, json, os, re, subprocess, sys

TESTS = 281  # unit tests before the migration; the number must never drop
MARK = ' = "allow" # lint-migration\n'
RING = ["--no-default-features", "--features", "tls-ring", "--target-dir", "target/ring"]
# Exceptions the migration may add. Anything else needs the maintainer.
EXPECT = {"missing_errors_doc", "missing_panics_doc", "panic_in_result_fn", "expect_used",
    "unwrap_used", "unwrap_in_result", "panic", "indexing_slicing", "too_long_first_doc_paragraph",
    "struct_excessive_bools", "map_err_ignore", "unnecessary_wraps", "print_stdout", "missing_const_for_fn",
    "dead_code"}  # dead_code: only on other platforms

def lints():
    """Every reported lint as (name, file, line, column) -> message."""
    run = subprocess.run(["cargo", "clippy", "--locked", "--all-targets", "--all-features",
        "--message-format=json"], capture_output=True, text=True)
    found, broken = {}, []
    for line in run.stdout.splitlines():
        entry = json.loads(line)
        if entry["reason"] != "compiler-message" or "acme-client-rs" not in entry["package_id"]:
            continue
        msg = entry["message"]
        code = (msg.get("code") or {}).get("code")
        span = next((s for s in msg["spans"] if s["is_primary"]), None)
        if msg["level"] == "error" and (code is None or re.match(r"E\d+$", code)) and span:
            broken.append(f"{span['file_name']}:{span['line_start']} {msg['message']}")
        elif code and span:
            key = (code.replace("clippy::", ""), span["file_name"], span["line_start"], span["column_start"])
            found.setdefault(key, msg)
    if broken:
        sys.exit("THE CODE DOES NOT COMPILE:\n" + "\n".join(dict.fromkeys(broken)))
    if not run.stdout:
        sys.exit(run.stderr[-3000:])
    return found

def show(*names, found=None):
    found = lints() if found is None else found
    mine = sorted(k for k in found if k[0] in names)
    for name, path, line, col in mine:
        span = next(s for s in found[name, path, line, col]["spans"] if s["is_primary"])
        text = span["text"][0]["text"].strip()[:90] if span["text"] else ""
        print(f"{name}  {path}:{line}:{col}  {text}")
    other = collections.Counter(k[0] for k in found if k[0] not in names)
    print(f"{len(mine)} left: {', '.join(names)}")
    if other:
        print("OTHER LINTS NOW FAIL:", ", ".join(f"{k} ({n})" for k, n in other.most_common()))

def open_lint(*names):
    text = open("Cargo.toml").read()
    for name in names:
        if f"\n{name}{MARK}" not in text:
            sys.exit(f"{name} is not one of the temporary exceptions")
        text = text.replace(f"\n{name}{MARK}", f'\n{name} = "deny"\n')
    open("Cargo.toml", "w").write(text)
    show(*names)

def write_edits(edits):
    """Apply {file: {(start, end, new)}} on bytes, last first, without overlaps."""
    count = 0
    for path, items in edits.items():
        data, limit = open(path, "rb").read(), None
        for start, end, new in sorted(items, reverse=True):
            if limit is not None and end > limit:
                continue
            data, limit, count = data[:start] + new.encode() + data[end:], start, count + 1
        open(path, "wb").write(data)
    subprocess.run(["cargo", "fmt"], check=True)
    return count

def fix(*names):
    """Apply clippy's own suggestion for these lints; some fixes only become possible after others."""
    for _ in range(4):
        edits, found = collections.defaultdict(set), lints()
        for key, msg in found.items():
            if key[0] not in names:
                continue
            if key[0] == "assertions_on_result_states":  # clippy suggests `unwrap`; a message is enough
                span = next(s for s in msg["spans"] if s["is_primary"])
                text = open(key[1], "rb").read()[span["byte_start"]:span["byte_end"]].decode()
                word = "succeed" if re.search(r"\.is_ok\(\)\s*,?\s*\)$", text) else "fail"
                body = re.sub(r",?\s*\)$", f', "must {word}")', text)
                edits[key[1]].add((span["byte_start"], span["byte_end"], body))
                continue
            if key[0] == "doc_paragraphs_missing_punctuation":  # clippy has no fix after `)`
                span = next(s for s in msg["spans"] if s["is_primary"])
                edits[key[1]].add((span["byte_end"], span["byte_end"], "."))
                continue
            if key[0] == "unused_results":  # say what is ignored
                span = next(s for s in msg["spans"] if s["is_primary"])
                kind = msg["message"].split("`")[1]
                if not re.match(r"&|bool$|usize$", kind):
                    edits[key[1]].add((span["byte_start"], span["byte_start"], "drop("))
                    edits[key[1]].add((span["byte_end"] - 1, span["byte_end"] - 1, ")"))
                else:
                    edits[key[1]].add((span["byte_start"], span["byte_start"], f"let _: {kind} = "))
                continue
            if key[0] == "unnecessary_wraps":  # `fn x() -> Result<()> { ...; Ok(()) }`
                data = open(key[1], "rb").read()
                start = data.rindex(b"\n", 0, next(s for s in msg["spans"] if s["is_primary"])["byte_start"]) + 1
                pad = re.match(rb" *", data[start:])[0]
                end = data.index(b"\n" + pad + b"}\n", start)
                body, n = re.subn(r"\) -> (?:anyhow::)?Result<\(\)> \{", ") {", data[start:end].decode(), count=1)
                if n and body.endswith("Ok(())"):
                    edits[key[1]].add((start, end, body.removesuffix("Ok(())").rstrip()))
                continue
            if key[0] == "unfulfilled_lint_expectations":  # the exception is no longer needed
                span = next(s for s in msg["spans"] if s["is_primary"])
                data = open(key[1], "rb").read()
                start = data.rindex(b"#", 0, span["byte_start"])
                end = data.index(b")]", span["byte_end"]) + 2
                names_ = data[start:data.index(b"reason", start)].count(b",")
                if names_ > 1:
                    start, end = span["byte_start"], data.index(b",", span["byte_end"]) + 1
                edits[key[1]].add((start, end, ""))
                continue
            if key[0] == "too_long_first_doc_paragraph":  # end the paragraph after its first sentence
                span = next(s for s in msg["spans"] if s["is_primary"])
                text = open(key[1], "rb").read()[span["byte_start"]:span["byte_end"]].decode()
                pad = " " * (span["column_start"] - 1)
                if m := re.search(r"(?<!e\.g)(?<!i\.e)\.(?=\s+(?:///\s*)?[`A-Z])", text):
                    rest = re.sub(r"^\s*(?:///)?\s*", "", text[m.end():])
                    edits[key[1]].add((span["byte_start"], span["byte_end"], f"{text[:m.end()]}\n{pad}///\n{pad}/// {rest}"))
                continue
            if key[0] in ("redundant_imports", "unused_imports"):  # whole lines; else clippy's own fix
                span = next(s for s in msg["spans"] if s["is_primary"])
                line = span["text"][0]["text"]
                if re.fullmatch(r"\s*use [\w:]+(?: as _)?;", line):
                    start = span["byte_start"] - span["column_start"] + 1
                    stop, data = start + len(line.encode()) + 1, open(key[1], "rb").read()
                    if m := re.search(rb"(?:\n|^)( *#\[[^\n]*\]\n)$", data[:start]): start = m.start(1)  # its attribute
                    edits[key[1]].add((start, stop, ""))
                    continue
            for child in msg["children"]:
                parts = [s for s in child["spans"] if s["suggested_replacement"] is not None]
                if parts and all(s["suggestion_applicability"] in ("MachineApplicable", "MaybeIncorrect") for s in parts):
                    for s in parts:
                        edits[s["file_name"]].add((s["byte_start"], s["byte_end"], s["suggested_replacement"]))
                    break
        if not edits:
            break
        print(f"{write_edits(edits)} edits applied")
    show(*names, found=None if edits else found)

def scopes(lines):
    """(first line, last line, indent) of the file and of each inline module, 0-based."""
    result = [(0, len(lines) - 1, "")]
    for i, line in enumerate(lines):
        if m := re.match(r"( *)(?:pub(?:\([a-z]+\))? )?mod \w+ \{$", line):
            end = next(j for j in range(i + 1, len(lines)) if lines[j] == m[1] + "}")
            result.append((i + 1, end, m[1] + "    "))
    return result

def names(lines, scope, inner):
    """Names that the module itself declares or imports -> path ('' if declared)."""
    first, last, pad = scope
    text = "\n".join(l for i, l in enumerate(lines[first:last + 1], first)
        if not any(a <= i <= b for a, b, _ in inner))
    known = {}
    for m in re.finditer(rf"(?m)^{pad}(?:pub(?:\([a-z]+\))? )?(?:const |async )*(?:struct|enum|trait|type|mod|fn|const|static|union) (\w+)", text):
        known[m[1]] = ""
    def flat(tree, prefix):
        depth, part, parts = 0, "", []
        for ch in tree:
            if ch == "," and depth == 0: parts.append(part); part = ""; continue
            depth += (ch == "{") - (ch == "}"); part += ch
        for part in filter(None, (p.strip() for p in parts + [part])):
            if m := re.match(r"(.*?)::\{(.*)\}$", part, re.S): flat(m[2], prefix + m[1] + "::")
            else:
                path, _, alias = part.partition(" as ")
                full = (prefix + path).removesuffix("::self")
                known[alias or full.split("::")[-1]] = full
    for m in re.finditer(rf"(?ms)^{pad}(?:pub(?:\([a-z]+\))? )?use (.*?);", text): flat(m[1], "")
    return known

def imports():
    """Turn long paths into imports where that is certainly safe."""
    crates = set(re.findall(r"(?m)^([a-z0-9_-]+) *=", open("Cargo.toml").read().split("[lints")[0])) | {"std", "core", "alloc"}
    wanted, edits, skipped = collections.defaultdict(dict), collections.defaultdict(set), []
    by_file = collections.defaultdict(list)
    for key, msg in lints().items():
        if key[0] == "absolute_paths":
            by_file[key[1]].append(next(s for s in msg["spans"] if s["is_primary"]))
    for path, spans in by_file.items():
        data = open(path, "rb").read(); lines = data.decode().split("\n"); mods = scopes(lines)
        known = {}
        for span in spans:
            row = span["line_start"] - 1
            m = re.match(r"(?:::)?\w+(?:\s*::\s*\w+)+", data[span["byte_start"]:].decode())
            scope = max((s for s in mods if s[0] <= row <= s[1]), key=lambda s: s[0])
            if scope not in known:
                known[scope] = names(lines, scope, [s for s in mods if s[0] > scope[0] and s[1] <= scope[1]])
            segs = re.split(r"\s*::\s*", m[0].removeprefix("::")); full = "::".join(segs)
            # The enclosing item, to see whether it is platform-specific.
            top = next((i for i in range(row, scope[0] - 1, -1) if re.match(rf"{scope[2]}[a-z#/]", lines[i]) and not lines[i].strip().startswith(("#", "//"))), row)
            attrs = []
            while top > scope[0] and lines[top - 1].strip().startswith(("#", "//")): top -= 1; attrs.append(lines[top])
            line = row  # a `#[cfg]` on the statement itself
            while line > top and not re.search(r"[;{}]$", lines[line - 1].strip()): line -= 1; attrs.append(lines[line])
            special = any("cfg(" in a for a in attrs) or re.match(r"(std|core)::os::|nix::|libc::", full)
            kind = next((i for i, s in enumerate(segs) if re.match(r"[A-Z][a-z]|[A-Z]$", s) or re.match(r"[A-Z]+[a-z]", s)), None)
            if kind is not None and segs[kind] not in ("Result", "Error"): cut = kind
            else: cut = len(segs) - 2 if kind is None else kind - 1
            def usable(cut):
                name, target = segs[cut], "::".join(segs[:cut + 1])
                if cut == 0 or name in crates or name in ("self", "super", "crate"): return None
                taken = known[scope].get(name, wanted[path, scope].get(name))
                return (name, target) if taken in (None, target) else None
            other = cut - 1 if cut == kind else cut + 1 if kind is None else 0
            choice = usable(cut) or usable(other)
            if not choice:
                skipped.append((path, row + 1, full, "name clash")); continue
            name, target = choice
            if special and known[scope].get(name) != target:
                skipped.append((path, row + 1, full, "platform-specific code")); continue
            if known[scope].get(name) != target: wanted[path, scope][name] = target
            rest = segs[target.count("::"):]
            edits[path].add((span["byte_start"], span["byte_start"] + len(m[0].encode()), "::".join(rest)))
        for scope in {s for p, s in wanted if p == path}:
            if not wanted[path, scope]: continue
            row = scope[0]
            while re.match(r"\s*(//!|#!\[|$)", lines[row]) or lines[row].strip() == "extern crate alloc;":
                if lines[row].strip().startswith("#![") and not lines[row].rstrip().endswith("]"):
                    while not lines[row].rstrip().endswith(")]"): row += 1
                row += 1
            at = len("\n".join(lines[:row]).encode()) + (1 if row else 0)
            block = "".join(f"{scope[2]}use {t};\n" for t in sorted(set(wanted[path, scope].values())))
            edits[path].add((at, at, block))
    print(f"{write_edits(edits)} edits applied")
    for item in skipped: print("BY HAND {}:{} {} ({})".format(*item))
    show("absolute_paths")

WORDS = dict(e="error", v="value", s="text", c="symbol", p="path", r="request", d="domain", b="byte",
    t="token", a="authz", f="file", u="url", m="meta", q="record", h="headers", o="octets", l="lookup", k="key")
PARTS = re.compile(r"""//[^\n]*|b?r(#+)".*?"\1|b?"(?:\\.|[^"\\])*"|b?'(?:\\.|[^'\\\n])'|[^/"'br]+|.""", re.S)

def rename(text, old, new):
    """Rename a variable in code and in `{old}` of format strings, not in other text."""
    def part(m):
        t = m[0]
        if t.startswith("//"): return t
        if '"' in t: return re.sub(r"(?<!\{)\{" + old + r"(?=[}:])", "{" + new, t)
        return t
    # single characters from PARTS are glued together again, so that words stay whole
    out, code = [], ""
    def flush(code): return re.sub(rf"(?<![\w'])(?<!(?<!\.)\.){old}(?![\w'!(])", new, code)
    for m in PARTS.finditer(text):
        if m[0].startswith("//") or '"' in m[0] or (len(m[0]) > 2 and m[0][-1] == "'" and m[0].lstrip("b")[0] == "'"):
            out += [flush(code), part(m)]; code = ""
        else: code += m[0]
    return "".join(out) + flush(code)

def names_():
    """Give one-letter variables a name, from names.txt or else from WORDS."""
    table = dict((tuple(l.split("|")[:3]), l.split("|")[3]) for l in open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "names.txt")).read().split("\n") if l)
    todo = collections.defaultdict(set)
    for key in lints():
        if key[0] == "min_ident_chars":
            lines = open(key[1]).read().split("\n"); row = key[2] - 1
            is_fn = lambda l: re.match(r"( *)(?:pub(?:\([a-z]+\))? )?(?:const |async )*fn (\w+)", l)
            top = next((i for i in range(row, -1, -1) if (m := is_fn(lines[i])) and len(m[1]) <= len(lines[row]) - len(lines[row].lstrip())), None)
            if top is not None: todo[key[1], top].add(lines[row][key[3] - 1])
            else: print(f"BY HAND {key[1]}:{key[2]}")
    for (path, top), letters in sorted(todo.items(), reverse=True):
        lines = open(path).read().split("\n"); head = re.match(r"( *).*?fn (\w+)", lines[top])
        end = next(i for i in range(top, len(lines)) if lines[i].startswith(head[1] + "}"))
        body = "\n".join(lines[top:end + 1])
        for old in sorted(letters):
            short = path.removeprefix("src/")
            new = table.get((short, head[2], old)) or table.get((short, "*", old)) or WORDS[old]
            if re.search(rf"(?<![\w.\"]){new}(?![\w(!\"])", re.sub(r"//.*|\"[^\"]*\"", "", body)):
                print(f"BY HAND {path}:{top + 1} {head[2]}: `{old}` cannot become `{new}`, which is already used"); continue
            body = rename(body, old, new)
        lines[top:end + 1] = body.split("\n"); open(path, "w").write("\n".join(lines))
    subprocess.run(["cargo", "fmt"], check=True)  # breaks some lines that became longer ...
    fix("semicolon_if_nothing_returned")         # ... which then need a `;`
    subprocess.run(["cargo", "fmt"], check=True)
    show("min_ident_chars")

def docs(path):
    """What is undocumented in one file; and proof that only comments changed since the last commit."""
    code = lambda t: "\n".join(l for l in t.split("\n") if l.strip() and not l.strip().startswith("//"))
    old = subprocess.run(["git", "show", f"HEAD:{path}"], capture_output=True, text=True, check=True).stdout
    if code(old) != code(open(path).read()): sys.exit(f"{path}: CODE CHANGED. Only `///` and `//!` lines may change here")
    found = lints(); left = 0
    for key in sorted(found):
        if key[1] == path and key[0].startswith(("missing_", "doc_", "too_long")):
            span = next(s for s in found[key]["spans"] if s["is_primary"])
            print(f"{key[2]}: {key[0]}: {span['text'][0]['text'].strip()[:90]}"); left += 1
    print(f"{left} left in {path}")
    rest = collections.Counter(k[1] for k in found if k[0].startswith("missing_"))
    print("Other files:", ", ".join(f"{f} ({n})" for f, n in sorted(rest.items()) if f != path) or "none left")

def help_text():
    """The complete --help output: `///` comments on clap types end up in it."""
    subprocess.run(["cargo", "build", "--quiet", "--locked"], check=True)
    ask = lambda *a: subprocess.run(["target/debug/acme-client-rs", *a, "--help"], capture_output=True, text=True, check=True).stdout
    top = ask()
    names = re.findall(r"(?m)^  ([a-z][a-z0-9-]+)(?: |$)", top.split("Commands:")[1].split("Options:")[0])
    return top + "".join(ask(n) for n in names if n != "help")

def check():
    def run(title, *cmd, **env):
        r = subprocess.run(cmd, capture_output=True, text=True, env={**os.environ, **env})
        if r.returncode:
            print((r.stdout + r.stderr)[-4000:], f"\nFAILED: {title}", flush=True); os._exit(1)
        return r.stdout
    run("formatting", "cargo", "fmt", "--all", "--", "--check")
    clippy, deny = ["cargo", "clippy", "--quiet", "--locked"], ["--", "-D", "warnings"]
    with concurrent.futures.ThreadPoolExecutor() as pool:  # separate target folders, so they do not wait for each other
        others = [pool.submit(run, "clippy with tls-ring", *clippy, "--all-targets", *RING, *deny),
            pool.submit(run, "clippy of the release build", *clippy, "--release", "--target-dir", "target/rel", *deny)]
        run("clippy", *clippy, "--all-targets", "--all-features", *deny)
        out = run("tests", "cargo", "test", "--locked")
        for other in others: other.result()
    m = re.search(r"test result: ok\. (\d+) passed; 0 failed; (\d+) ignored", out)
    if not m or int(m[1]) < TESTS or int(m[2]) != 3: sys.exit(f"FAILED: expected at least {TESTS} tests and 3 ignored: {m and m[0]}")
    run("documentation", "cargo", "doc", "--quiet", "--locked", "--no-deps", "--all-features")
    run("build", "cargo", "build", "--quiet", "--locked")
    run("documentation lint", "python3", "tests/lint-docs.py", ACME_BIN="target/debug/acme-client-rs")
    run("output safety", "bash", "tests/lint-output-safety.sh")
    before = subprocess.run(["git", "grep", "-hoE", r"(allow|expect)\([^\"]*", "lint-migration-start", "--", "src"], capture_output=True, text=True).stdout
    old = set(re.findall(r"\w+", before))
    new = set()
    for root, _, files in os.walk("src"):
        for f in files:
            for body in re.findall(r"#!?\[(?:cfg_attr\(.*?, *)?expect\((.*?)reason", open(f"{root}/{f}").read(), re.S):
                new |= set(re.findall(r"(?:clippy::)?(\w+)\s*,", body))
    if extra := new - EXPECT - old: sys.exit("FAILED: exceptions that need the maintainer: " + ", ".join(sorted(extra)))
    def profile(text): return sorted(text.replace(MARK, ' = "deny"\n').split("\n[lints", 1)[1].split("\n"))
    start = subprocess.run(["git", "show", "lint-migration-start:Cargo.toml"], capture_output=True, text=True, check=True).stdout
    changed = set(profile(open("Cargo.toml").read())) ^ set(profile(start))
    if changed: sys.exit("FAILED: the lint profile was changed: " + "; ".join(sorted(changed)))
    if help_text() != open(".git/help-before.txt").read(): sys.exit("FAILED: the --help output changed. Compare with .git/help-before.txt")
    left = open("Cargo.toml").read().count(MARK)
    print(f"{m[1]} tests passed, {left} temporary exceptions left\nALL CHECKS PASSED")

command = sys.argv[1] if len(sys.argv) > 1 else ""
if command in ("open", "list", "fix") and len(sys.argv) > 2: {"open": open_lint, "list": show, "fix": fix}[command](*sys.argv[2:])
elif command == "docs" and len(sys.argv) == 3: docs(sys.argv[2])
elif command == "save-help": open(".git/help-before.txt", "w").write(help_text())
elif command == "names": names_()
elif command == "imports": imports()
elif command == "check": check()
else: sys.exit("usage: lint.py open|list|fix <lint>... | save-help | docs <file> | names | imports | check")
