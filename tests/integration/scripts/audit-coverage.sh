#!/usr/bin/env bash
# Coverage audit gate - enumerates the agent's observable surface
# (eBPF programs, CLI subcommands, domain modules, the capabilities of
# capabilities.json and the operations of openapi.json, method and path) and verifies that
# every entry has a row in tests/integration/coverage-matrix.yaml, or for
# an operation, a suite requesting it with its method and reading the answer. The two last lines
# printed are the matrix summary (rows, and the behaviours of them no suite runs against
# `matrix_gap_ceiling`) and, last, the routes summary the meta runner scripts/audit-surfaces.sh
# collects.
#
# Modes:
#   audit-coverage.sh             check only - exit 1 on any missing row
#   audit-coverage.sh --render    update the fenced coverage block in
#                                 tests/integration/README.md in-place
#   audit-coverage.sh --check-render
#                                 render to a temp buffer and fail if it
#                                 differs from the current README block
#                                 (used by CI to detect stale tables)
#   audit-coverage.sh --help
#
# Requires python3 + PyYAML (preinstalled on ubuntu-latest runners).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INTEG_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${INTEG_DIR}/../.." && pwd)"

MODE="${1:-audit}"

case "${MODE}" in
  --help|-h)
    sed -n '2,21p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
    exit 0
    ;;
  --render|--check-render|audit) ;;
  *)
    echo "unknown mode: ${MODE}" >&2
    exit 2
    ;;
esac

if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 required" >&2
  exit 2
fi

exec python3 - "${REPO_ROOT}" "${INTEG_DIR}" "${MODE}" <<'PY'
import json
import os
import re
import sys
from pathlib import Path

try:
    import yaml
except ImportError:
    sys.stderr.write(
        "PyYAML not installed. apt: python3-yaml | pip: pyyaml\n"
    )
    sys.exit(2)

repo_root = Path(sys.argv[1])
integ_dir = Path(sys.argv[2])
mode = sys.argv[3]

matrix_path = integ_dir / "coverage-matrix.yaml"
readme_path = integ_dir / "README.md"
suites_dir = integ_dir / "suites"
# Perf suites live in a sibling tree (tests/perf) and are referenced from
# the matrix as `perf/NN`. They run from tests/perf/Makefile, not the
# integration CI matrix, but the audit must still resolve their ids.
perf_dir = integ_dir.parent / "perf"

if not matrix_path.exists():
    sys.stderr.write(f"coverage matrix missing: {matrix_path}\n")
    sys.exit(2)

with matrix_path.open() as fh:
    matrix = yaml.safe_load(fh)

skip_domains = set(matrix.get("skip_domains") or [])
# `nested_cli_subcommands` lists logical CLI surfaces that are nested
# under a parent `Command` variant (e.g. `nat nptv6 ...`). They are
# documented as cli_subcommand rows for traceability but don't appear
# as top-level variants in cli/args.rs, so the audit must not flag them as
# extras.
allowed_nested_cli = set(matrix.get("nested_cli_subcommands") or [])
rows = matrix.get("coverage") or []
owners = set((matrix.get("owners") or {}).keys())
route_entries = matrix.get("routes") or {}
routes_gap_ceiling = matrix.get("routes_gap_ceiling")
matrix_gap_ceiling = matrix.get("matrix_gap_ceiling")

# ── Enumerate observable surface on disk ────────────────────────────
ebpf_dir = repo_root / "crates" / "ebpf-programs"
disk_ebpf = sorted(
    p.name
    for p in ebpf_dir.iterdir()
    if p.is_dir() and (p / "Cargo.toml").exists()
) if ebpf_dir.exists() else []

domain_dir = repo_root / "crates" / "domain" / "src"
disk_domains = sorted(
    p.name
    for p in domain_dir.iterdir()
    if p.is_dir() and p.name not in skip_domains
) if domain_dir.exists() else []

# The command enum lives in the CLI library's argument module. A missing file
# is an error rather than an empty list: an empty list reads every CLI row as
# extra and every command as covered, which is how a move went unnoticed.
cli_path = repo_root / "crates" / "agent" / "src" / "cli" / "args.rs"
if not cli_path.exists():
    sys.stderr.write(f"CLI argument module not found at {cli_path}\n")
    sys.exit(2)
src = cli_path.read_text()
m = re.search(r"pub enum Command\s*\{(.*?)\n\}", src, re.DOTALL)
if not m:
    sys.stderr.write(f"could not locate `pub enum Command` in {cli_path}\n")
    sys.exit(2)
body = m.group(1)
variant_re = re.compile(r"^\s*([A-Z][A-Za-z0-9]*)\s*(\(|,|\{)", re.M)
disk_cli = sorted({v.group(1).lower() for v in variant_re.finditer(body)})

capabilities_path = repo_root / "capabilities.json"
disk_capabilities: list[str] = []
if capabilities_path.exists():
    catalogue = json.loads(capabilities_path.read_text())
    disk_capabilities = [c["id"] for c in catalogue.get("capabilities", [])]

openapi_path = repo_root / "openapi.json"
# A route is an operation: the method and the path together, so a suite that
# requests a path with another method covers nothing.
HTTP_METHODS = ("get", "post", "put", "patch", "delete")
disk_routes: list[str] = []
if openapi_path.exists():
    disk_routes = sorted(
        f"{method.upper()} {path}"
        for path, item in json.loads(openapi_path.read_text()).get("paths", {}).items()
        for method in item
        if method in HTTP_METHODS
    )
# Fewer operations than this means the scan no longer reads openapi.json the
# way it is written: lower it only with the change that removes an operation.
ROUTES_FLOOR = 151

# ── Index matrix rows by kind ───────────────────────────────────────
by_kind: dict[str, dict[str, dict]] = {}
dups: list[str] = []
for row in rows:
    kind = row.get("kind")
    feat = row.get("feature")
    if not kind or not feat:
        sys.stderr.write(f"row missing kind/feature: {row!r}\n")
        sys.exit(2)
    bucket = by_kind.setdefault(kind, {})
    if feat in bucket:
        dups.append(f"{kind}/{feat}")
    bucket[feat] = row

# ── Compare against disk ────────────────────────────────────────────
groups = [
    ("ebpf_program", disk_ebpf),
    ("cli_subcommand", disk_cli),
    ("domain_module", disk_domains),
    ("capability", disk_capabilities),
]

missing: list[str] = []
extra: list[str] = []
for kind, disk in groups:
    matrix_set = set(by_kind.get(kind, {}).keys())
    disk_set = set(disk)
    for feat in sorted(disk_set - matrix_set):
        missing.append(f"  - kind={kind} feature={feat}")
    for feat in sorted(matrix_set - disk_set):
        if kind == "cli_subcommand" and feat in allowed_nested_cli:
            continue
        extra.append(f"  - kind={kind} feature={feat}")

# ── Cross-check suite ids ───────────────────────────────────────────
known_suites: set[str] = set()
if suites_dir.exists():
    for p in suites_dir.iterdir():
        m = re.match(r"^(\d{2,})-", p.name)
        if m:
            known_suites.add(m.group(1))

known_perf_suites: set[str] = set()
if perf_dir.exists():
    for p in perf_dir.iterdir():
        m = re.match(r"^(\d{2,})-.*\.bats$", p.name)
        if m:
            known_perf_suites.add(f"perf/{m.group(1)}")
known_suites |= known_perf_suites

# A surface whose only caller lives in a sibling repository is asserted
# there: `elsewhere` names `<sibling>/<id>` and resolves under that
# sibling's suites directory when it is checked out beside this tree.
sibling_suite_dirs = {
    "ebpfsentinel-enterprise": Path("tests/integration/suites"),
    "ebpfsentinel-operator/coexistence": Path("tests/coexistence/suites"),
}
sibling_root = repo_root.parent

def resolve_elsewhere(ref: str) -> str | None:
    """None when the reference resolves or its sibling is absent, else why not."""
    m = re.match(r"^(.+)/(\d{2,})$", ref)
    if not m or m.group(1) not in sibling_suite_dirs:
        return f"`{ref}` is not <sibling>/<id> with a known sibling"
    repo = m.group(1).split("/")[0]
    if not (sibling_root / repo).is_dir():
        unverified_elsewhere.append(ref)
        return None
    d = sibling_root / repo / sibling_suite_dirs[m.group(1)]
    if d.is_dir() and any(p.name.startswith(m.group(2) + "-") and p.suffix == ".bats" for p in d.iterdir()):
        return None
    return f"`{ref}` names no suite under {repo}/{sibling_suite_dirs[m.group(1)]}"

stale_suite_refs: list[str] = []
tbd_rows: list[str] = []
bad_owners: list[str] = []
unverified_elsewhere: list[str] = []
for row in rows:
    feat = row.get("feature")
    kind = row.get("kind")
    suites = row.get("suites") or []
    elsewhere = row.get("elsewhere") or []
    for ref in elsewhere:
        why = resolve_elsewhere(ref)
        if why:
            stale_suite_refs.append(f"  - {kind}/{feat} elsewhere: {why}")
    if not suites and not elsewhere:
        stale_suite_refs.append(f"  - {kind}/{feat} lists neither suites nor elsewhere")
    if suites == ["TBD"]:
        owner = row.get("owner")
        if owner not in owners:
            bad_owners.append(f"  - {kind}/{feat} owner={owner!r}")
        tbd_rows.append(f"  - {kind}/{feat} (owner: {owner})")
        continue
    for s in suites:
        if s not in known_suites:
            stale_suite_refs.append(f"  - {kind}/{feat} references suite {s}")

# ── Behaviours of a covered row that no suite runs ──────────────────
# A note says what the suites assert. A sentence admitting that a behaviour
# runs nowhere belongs in the row's `gap`, where the ceiling counts it, or the
# ledger reads the row as covered.
ADMITS_UNRUN = re.compile(
    r"\bno suite\b|\bis not run\b|\bnot run yet\b|\bno test\b|\buntested\b",
    re.IGNORECASE,
)
matrix_gaps: list[str] = []
unrun_in_notes: list[str] = []
for row in rows:
    feat = row.get("feature")
    kind = row.get("kind")
    gap = row.get("gap")
    if gap is not None:
        if not isinstance(gap, str) or not gap.strip():
            unrun_in_notes.append(f"  - {kind}/{feat} has an empty `gap`")
        else:
            matrix_gaps.append(f"  - {kind}/{feat}: {gap}")
    note = row.get("notes") or ""
    if isinstance(note, str) and ADMITS_UNRUN.search(note):
        unrun_in_notes.append(
            f"  - {kind}/{feat} notes admit a behaviour no suite runs; move that sentence to `gap`"
        )

# ── Assertions true for any answer ──────────────────────────────────
# `[ "${x:-0}" -ge 0 ]` holds for every number and for no answer at all, so a
# test resting on it asserts nothing and a row citing the suite is covered by
# nothing. Any such line in a suite fails.
TAUTOLOGY = re.compile(r'\[\s*"\$\{\w+:-0\}"\s+-ge\s+0\s*\]')
tautologies: list[str] = []
if suites_dir.exists():
    for p in sorted(suites_dir.glob("*.bats")):
        for n, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
            if line.lstrip().startswith("#"):
                continue
            if TAUTOLOGY.search(line):
                tautologies.append(f"  - {p.name}:{n}: {line.strip()}")

# ── Log sentences a suite waits for that no code writes ─────────────
# A test grepping the agent's log for a sentence passes only if some code
# still writes it. Each fixed sentence a suite requires (`grep` on
# AGENT_LOG_FILE, not negated, no pattern syntax) must be part of a string
# literal of the userspace crates, a format string's `{...}` matching any
# text and the sentence starting and ending in its fixed parts. A sentence the code stopped writing fails here rather than as an
# env-skip or a timeout on a lane.
def rust_literals(text: str) -> list[str]:
    text = re.sub(r"\\\n\s*", "", text)
    return [m.group(1) for m in re.finditer(r'"((?:[^"\\]|\\.)*)"', text)]

code_literals: list[str] = []
for p in sorted((repo_root / "crates").rglob("*.rs")):
    if "ebpf-programs" in p.parts:
        continue
    code_literals.extend(rust_literals(p.read_text(encoding="utf-8", errors="ignore")))
code_text = "\n".join(code_literals)
format_parts = [
    [part for part in re.split(r"\{[^{}]*\}", lit) if part]
    for lit in code_literals
    if re.search(r"\{[^{}]*\}", lit)
]

def rest_fits(rest: str, parts: list[str], m: int) -> bool:
    """`rest` is placeholder text, then a non-empty start of parts[m], or
    the whole of parts[m] followed by what fits the parts after it."""
    if m >= len(parts):
        return False
    if any(parts[m].startswith(rest[t:]) for t in range(len(rest))):
        return True
    i = rest.find(parts[m])
    while i >= 0:
        if rest_fits(rest[i + len(parts[m]):], parts, m + 1):
            return True
        i = rest.find(parts[m], i + 1)
    return False

def renders(sentence: str, parts: list[str]) -> bool:
    """Whether `sentence` can be read in a rendering of the format string:
    it starts inside one fixed part and ends inside a later one."""
    for i in range(len(parts) - 1):
        for k in range(1, min(len(parts[i]), len(sentence)) + 1):
            if parts[i].endswith(sentence[:k]) and rest_fits(sentence[k:], parts, i + 1):
                return True
    return False

LOG_GREP = re.compile(
    r"""(?P<neg>!\s*)?grep\s+(?P<flags>(?:-[A-Za-z]+\s+)*)(?:'(?P<sq>[^']+)'|"(?P<dq>[^"$]+)")\s+"?\$\{?AGENT_LOG_FILE"""
)
unwritten_log_lines: list[str] = []
if suites_dir.exists():
    for p in sorted(suites_dir.glob("*.bats")):
        for n, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
            if line.lstrip().startswith("#"):
                continue
            for m in LOG_GREP.finditer(line):
                # The quotes of a JSON log line's message are the log's own.
                sentence = (m.group("sq") or m.group("dq")).strip('"')
                if m.group("neg") or "E" in m.group("flags") or "P" in m.group("flags"):
                    continue
                if re.search(r"[\\\[\]*^$]", sentence):
                    continue
                if sentence in code_text or any(renders(sentence, f) for f in format_parts):
                    continue
                unwritten_log_lines.append(f"  - {p.name}:{n}: {sentence}")

# ── Routes: found in the suites, or listed with suites or an owner ──
# A route counts where code requests it and reads the answer: a full-line
# comment naming a path requests nothing, a path requested inside a lib helper
# is requested by every suite that calls that helper, directly or through
# another helper, and inside one `@test` an assertion (`assert_*`, `jq -e`, a
# `[ ... ]` test, `grep -q`) must follow the line that requests the route, or
# the helper call that does. A path requested only in `setup_file`, or by a
# test that reads nothing back, is not covered. Tests whose only check is a
# status code are listed after the audit, for a reader to judge.
def uncommented(text: str) -> str:
    """The text without full-line comments, each command continued with a
    trailing backslash joined into one line, so the method a request is sent
    with sits on the line that names its path."""
    out: list[str] = []
    pending = ""
    for l in text.splitlines():
        if l.lstrip().startswith("#") and not pending:
            continue
        if l.rstrip().endswith("\\"):
            pending += l.rstrip()[:-1] + " "
            continue
        out.append(pending + l)
        pending = ""
    if pending:
        out.append(pending)
    return "\n".join(out)

func_def_re = re.compile(r"^\s*(?:function\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\(\)\s*\{?\s*$")
lib_funcs: dict[str, str] = {}
lib_dir = integ_dir / "lib"
if lib_dir.exists():
    for p in sorted(lib_dir.glob("*.bash")):
        name, body = None, []
        for line in uncommented(p.read_text()).splitlines():
            m = func_def_re.match(line)
            if m:
                if name:
                    lib_funcs[name] = lib_funcs.get(name, "") + "\n".join(body)
                name, body = m.group(1), []
            elif name:
                body.append(line)
        if name:
            lib_funcs[name] = lib_funcs.get(name, "") + "\n".join(body)

def word_re(name: str) -> re.Pattern:
    return re.compile(r"(?<![A-Za-z0-9_])" + re.escape(name) + r"(?![A-Za-z0-9_])")

# The method a line requests with: the helper it calls (`api_get`,
# `api_status`, `api_post`, ...), else a `curl` with `-X`/`--request`, or with
# a body and so a POST, or neither and so a GET. A line naming a path with no
# request on it requests nothing.
HELPER_METHOD = re.compile(r"(?<![A-Za-z0-9_])api_(get|status|post|put|patch|delete)(?![A-Za-z0-9_])")
EXPLICIT_METHOD = re.compile(r"(?:-X\s*|--request[\s=]+)[\"']?([A-Z]+)\b")
CURL = re.compile(r"(?<![A-Za-z0-9_-])curl(?![A-Za-z0-9_-])")
CURL_BODY = re.compile(r"\s(?:-d|--data(?:-[a-z]+)?|--json|-F|--form)[\s=]")

def method_of(line: str) -> str | None:
    explicit = EXPLICIT_METHOD.search(line)
    if explicit and (HELPER_METHOD.search(line) or CURL.search(line)):
        return explicit.group(1)
    helper = HELPER_METHOD.search(line)
    if helper:
        return "GET" if helper.group(1) == "status" else helper.group(1).upper()
    if CURL.search(line):
        return "POST" if CURL_BODY.search(line) else "GET"
    return None

class RoutePattern:
    """An operation as a line pattern: the path, with `{param}` read as one
    segment, on a line that requests it with the operation's method."""

    def __init__(self, route: str):
        self.method, path = route.split(" ", 1)
        rx = re.escape(path)
        rx = re.sub(r"\\\{[^}]*\\\}", r"[^/\\s\"']+", rx)
        self.path = re.compile(rx + r"(?![A-Za-z0-9_/-])")
        # A write answering `204` or a bare acknowledgement says nothing of
        # what it changed: it is read when a later GET of the resource it
        # changes (the path itself, or a path it extends, down to
        # `/api/v1/<name>`) has its answer read. A DELETE is read by the
        # list that no longer holds the entry, not by its status.
        self.read_back: list[RoutePattern] = []
        if self.method != "GET":
            segments = path.split("/")
            for end in range(len(segments), 3, -1):
                self.read_back.append(RoutePattern("GET " + "/".join(segments[:end])))

    def search(self, line: str):
        found = self.path.search(line)
        if found and method_of(line) == self.method:
            return found
        return None

    def names(self, text: str) -> bool:
        return bool(self.path.search(text))

def route_pattern(route: str) -> RoutePattern:
    return RoutePattern(route)

TEST_START = re.compile(r"^@test\s+[\"'](.*)[\"']\s*\{\s*$")
ASSERTION = re.compile(
    r"(?<![A-Za-z0-9_])(?:assert_[A-Za-z_]+|jq\s+(?:-[A-Za-z]*\s+)*-[A-Za-z]*e[A-Za-z]*\b"
    r"|grep\s+-[A-Za-z]*q|\[\[?\s|\bcmp\s|\bdiff\s)"
)
STATUS_ONLY = re.compile(
    r"^\s*(?:assert_http_status\b|\[\s+\"\$(?:output|status|code|http_code)\"\s+(?:=|-eq)\s+\"?\d{3}\"?\s+\])"
)

def blocks_of(text: str) -> tuple[list[tuple[str, list[str]]], dict[str, list[str]]]:
    """Each `@test` of a suite as its name and body lines, and the functions
    the suite defines for its tests, as their body lines."""
    tests: list[tuple[str, list[str]]] = []
    local: dict[str, list[str]] = {}
    current: list[str] | None = None
    for line in text.splitlines():
        test = TEST_START.match(line)
        func = func_def_re.match(line)
        if test:
            current = []
            tests.append((test.group(1), current))
        elif func and not line.startswith((" ", "\t")):
            current = local.setdefault(func.group(1), [])
        elif line.startswith("}"):
            current = None
        elif current is not None:
            current.append(line)
    return tests, local

def calls_of(names) -> re.Pattern | None:
    """One pattern matching a call to any of these functions, as a word."""
    if not names:
        return None
    alternatives = "|".join(re.escape(n) for n in sorted(names, key=len, reverse=True))
    return re.compile(r"(?<![A-Za-z0-9_])(" + alternatives + r")(?![A-Za-z0-9_])")

# What a request line keeps of the answer: `run` keeps it in `$output` and
# `$status`, an assignment in its variable, a redirection or `-o` in a file.
# A request keeping nothing has its answer read only by an assertion on the
# same line, the pipe into `jq -e` or `grep -q`, or the test it sits in.
RUN_PREFIX = re.compile(r"^\s*(?:!\s+)?run(?:\s+--?[A-Za-z-]+(?:=\S+)?)*\s")
ASSIGNED = re.compile(r"^\s*(?:(?:local|export|declare(?:\s+-[A-Za-z]+)?)\s+)?([A-Za-z_][A-Za-z0-9_]*)\+?=")
REDIRECT = re.compile(r"(?:(?<![0-9&])>>?|\s(?:-o|--output)\s+|\btee\s+(?:-a\s+)?)\s*[\"']?([^\s\"'|;&)]+)")
RUN_READERS = ("output", "status", "lines", "stderr", "stderr_lines")
RUN_CHECKS = re.compile(r"(?<![A-Za-z0-9_])(?:assert_(?:output|success|failure|line|equal|regex)|refute_(?:output|line))(?![A-Za-z0-9_])")

def refers(line: str, names: set[str], files: set[str]) -> bool:
    """Whether a line expands one of these variables or names one of these files."""
    for name in names:
        if re.search(r"\$\{?" + re.escape(name) + r"(?![A-Za-z0-9_])", line):
            return True
    return any(f in line for f in files)

def statement(lines, i: int) -> tuple[str, int]:
    """The line at `i` with its backslash continuations, and the index after it."""
    text = lines[i]
    j = i + 1
    while text.rstrip().endswith("\\") and j < len(lines):
        text = text.rstrip()[:-1] + " " + lines[j]
        j += 1
    return text, j

def kept(text: str) -> tuple[set[str], set[str], bool]:
    """The variables and files a request statement keeps its answer in, and
    whether it is a `run`."""
    names: set[str] = set()
    files: set[str] = set()
    is_run = bool(RUN_PREFIX.match(text))
    if is_run:
        names.update(RUN_READERS)
    assigned = ASSIGNED.match(text)
    if assigned:
        names.add(assigned.group(1))
    for target in REDIRECT.findall(text):
        if target.startswith("/dev/"):
            continue
        var = re.fullmatch(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?", target)
        if var:
            names.add(var.group(1))
        else:
            files.add(target)
    return names, files, is_run

def read_later(lines, start: int, names: set[str], files: set[str], is_run: bool, checking) -> bool:
    """Whether a line after the request asserts on what it kept: an assertion
    or a checking function expanding one of its variables or naming one of
    its files, a variable derived from them carrying the reading on. A
    variable assigned again from something else stops being the answer, and
    the next `run` replaces `$output`."""
    names = set(names)
    for line in lines[start:]:
        if is_run and RUN_PREFIX.match(line):
            names.difference_update(RUN_READERS)
            is_run = False
        if is_run and RUN_CHECKS.search(line):
            return True
        if not names and not files:
            return False
        if not refers(line, names, files):
            assigned = ASSIGNED.match(line)
            if assigned:
                names.discard(assigned.group(1))
            continue
        if ASSERTION.search(line) or any(call.search(line) for call in checking.values()):
            return True
        assigned = ASSIGNED.match(line)
        if assigned:
            names.add(assigned.group(1))
    return False

def reads_answer(lines, rx, calls, reading, checking) -> tuple[bool, bool]:
    """Whether these lines request the route, and whether an assertion reads
    the answer of that very request: on the request's own line, through what
    the request kept (`$output`, the variable it was assigned to, the file it
    was written to); or the call that requests it is to a function that reads the answer
    itself, or the path is handed to a function that checks what it gets
    back. `calls` matches a call to a function already known to request the
    route. An assertion elsewhere in the test, on another value, reads
    nothing of this answer."""
    requested = False
    i = 0
    while i < len(lines):
        text, after = statement(lines, i)
        direct = rx.search(text)
        called = set(calls.findall(text)) if calls else set()
        if not direct and not called:
            i += 1
            continue
        requested = True
        if called & reading:
            return True, True
        if direct and any(call.search(text) for call in checking.values()):
            return True, True
        if ASSERTION.search(text) or RUN_CHECKS.search(text):
            return True, True
        names, files, is_run = kept(text)
        if read_later(lines, after, names, files, is_run, checking):
            return True, True
        if direct and any(reads_answer(lines[after:], back, None, set(), checking)[1] for back in rx.read_back):
            return True, True
        i = after
    return requested, False

# The reading above on tests whose verdict is known, checked on every run so
# the gate cannot drift into crediting a request nobody reads. Each case is a
# test body requesting GET /api/v1/x and whether it reads that answer.
_KNOWN_READINGS = [
    ("api_get /api/v1/x >/dev/null\n[ \"$other\" = 1 ]", False),
    ("api_get /api/v1/x\nrun true\n[ \"$status\" -eq 0 ]", False),
    ("body=\"$(api_get /api/v1/x)\"\nbody=\"$(cat f)\"\n[ -n \"$body\" ]", False),
    ("body=\"$(api_get /api/v1/x)\"\n[ -n \"$other\" ]", False),
    ("api_get /api/v1/x | jq -e '.ok' >/dev/null", True),
    ("body=\"$(api_get /api/v1/x)\"\necho \"$body\" | jq -e '.ok'", True),
    ("local body\nbody=$(api_get /api/v1/x)\nn=\"$(echo \"$body\" | jq length)\"\n[ \"$n\" -gt 0 ]", True),
    ("run api_get /api/v1/x\nassert_success", True),
    ("run api_get /api/v1/x\n[[ \"$output\" == *ok* ]]", True),
    ("api_get /api/v1/x > \"$out\"\njq -e '.ok' \"$out\"", True),
    ("api_get /api/v1/x >/dev/null\n_load_http_status\n[ \"$HTTP_STATUS\" = 200 ]", False),
]
# The same for a write, DELETE /api/v1/x/{id}: read by a later GET of the
# list it changed, never by its own status nor by a list nobody reads.
_KNOWN_WRITE_READINGS = [
    ("api_delete /api/v1/x/1 >/dev/null\n_load_http_status\n[ \"$HTTP_STATUS\" = 204 ]", False),
    ("api_delete /api/v1/x/1 >/dev/null\napi_get /api/v1/x >/dev/null\n_load_http_status\n[ \"$HTTP_STATUS\" = 200 ]", False),
    ("api_delete /api/v1/x/1 >/dev/null\napi_get /api/v1/y | jq -e 'length == 0' >/dev/null", False),
    ("api_delete /api/v1/x/1 >/dev/null\nbody=\"$(api_get /api/v1/x)\"\necho \"$body\" | jq -e 'map(.id) | index(\"1\") == null'", True),
    ("api_delete \"/api/v1/x/${id}\" >/dev/null\napi_get \"/api/v1/x/${id}\" | jq -e '.error' >/dev/null", True),
]
_known_rx = route_pattern("GET /api/v1/x")
_known_write_rx = route_pattern("DELETE /api/v1/x/{id}")
_misread = [
    body for body, expected in _KNOWN_READINGS
    if reads_answer(body.split("\n"), _known_rx, None, set(), {}) != (True, expected)
] + [
    body for body, expected in _KNOWN_WRITE_READINGS
    if reads_answer(body.split("\n"), _known_write_rx, None, set(), {}) != (True, expected)
]
if _misread:
    sys.stderr.write("the routes gate misreads its own known cases:\n")
    for body in _misread:
        sys.stderr.write("  - " + body.replace("\n", " ; ") + "\n")
    sys.exit(2)

lib_lines = {name: body.splitlines() for name, body in lib_funcs.items()}
lib_text = "\n".join(lib_funcs.values())
parsed_suites: dict[str, tuple[list[tuple[str, list[str]]], dict[str, list[str]]]] = {}
suite_raw: dict[str, str] = {}
if suites_dir.exists():
    for p in sorted(suites_dir.iterdir()):
        m = re.match(r"^(\d{2,})-.*\.bats$", p.name)
        if m:
            suite_raw[m.group(1)] = uncommented(p.read_text())
            parsed_suites[m.group(1)] = blocks_of(suite_raw[m.group(1)])

def checkers(bodies: dict[str, list[str]]) -> dict[str, re.Pattern]:
    """The functions that assert on what they get, as the pattern of a line
    handing them an argument."""
    return {
        name: re.compile(r"^\s*(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+|!\s+|run\s+)*" + re.escape(name) + r"(?![A-Za-z0-9_])")
        for name, lines in bodies.items()
        if any(ASSERTION.search(line) for line in lines)
    }

def settle(bodies, rx, checking, requesting: dict, reading: set) -> None:
    """Grow the functions that request the route and those that read its
    answer until no body adds one."""
    changed = True
    while changed:
        changed = False
        calls = calls_of(requesting)
        for name, lines in bodies.items():
            did, read = reads_answer(lines, rx, calls, reading, checking)
            if did and name not in requesting:
                requesting[name] = True
                changed = True
            if read and name not in reading:
                reading.add(name)
                changed = True

lib_checking = checkers(lib_lines)
# A suite's own function shadows a library one of the same name.
suite_bodies = {s: {**lib_lines, **local} for s, (_, local) in parsed_suites.items()}
suite_checking = {s: checkers(bodies) for s, bodies in suite_bodies.items()}

def read_back(path: str) -> tuple[list[str], list[str]]:
    """The suites whose tests request the route and read the answer, and
    the tests that request it and read nothing back."""
    rx = route_pattern(path)
    asserted, silent = [], []
    in_lib = rx.names(lib_text)
    lib_requesting: dict[str, bool] = {}
    lib_reading: set[str] = set()
    if in_lib:
        settle(lib_lines, rx, lib_checking, lib_requesting, lib_reading)
    for suite, (blocks, local) in parsed_suites.items():
        # Nothing names the path: no line of this suite can request it.
        if not in_lib and not rx.names(suite_raw[suite]):
            continue
        # The library alone answers part of the question; a suite that
        # shadows none of its functions starts from that answer.
        shadowed = bool(set(local) & set(lib_lines))
        requesting = {} if shadowed else dict(lib_requesting)
        reading = set() if shadowed else set(lib_reading)
        settle(suite_bodies[suite], rx, suite_checking[suite], requesting, reading)
        calls = calls_of(requesting)
        for name, lines in blocks:
            did, read = reads_answer(lines, rx, calls, reading, suite_checking[suite])
            if read:
                if suite not in asserted:
                    asserted.append(suite)
            elif did:
                silent.append(f"{suite}: {name}")
    return sorted(asserted), silent

route_suites: dict[str, list[str]] = {}
route_silent: dict[str, list[str]] = {}
for path in disk_routes:
    route_suites[path], route_silent[path] = read_back(path)

# Tests whose only check is a status code: covered, but for a reader to judge.
status_only_tests: list[str] = []
for suite, (blocks, _) in parsed_suites.items():
    for name, lines in blocks:
        checks = [line for line in lines if ASSERTION.search(line)]
        if checks and all(STATUS_ONLY.match(line) for line in checks) and "/api/" in "\n".join(lines):
            status_only_tests.append(f"  - {suite}: {name}")

# Tests whose every check is an absence. `[[ "$out" != *x* ]]`, `refute_output`,
# `! grep` and `if grep ...; then false; fi` all hold when the call failed,
# when the stream was never opened and when the agent is not running, so a
# test resting on them alone passes on a dead service. Each such test must
# also assert something that arrived.
NEGATIVE = re.compile(
    r"\[\[[^\]]*!=\s*[\"']?\*"
    r"|(?<![A-Za-z0-9_])refute_(?:output|line)(?![A-Za-z0-9_])"
    r"|(?:^|[;&|]\s*|\brun\s+)!\s+(?:grep|jq)\b"
)
IF_PRESENT = re.compile(r"^\s*(?:el)?if\s+(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)*(?:grep|[^!].*\|\s*grep)\b")
FAILS = re.compile(r"(?<![A-Za-z0-9_])(?:false|return\s+1|exit\s+1|fail)(?![A-Za-z0-9_])")

def negative_lines(lines: list[str]) -> set[int]:
    """The indexes of the lines that check an absence."""
    found: set[int] = set()
    for i, line in enumerate(lines):
        if NEGATIVE.search(line):
            found.add(i)
            continue
        # `if grep X; then <fail>`: the branch that fails is the one where X
        # was found, so the test passes on X absent.
        # The condition may run over continuation lines (`|| grep ...`),
        # each of them part of the same absence.
        if IF_PRESENT.match(line):
            cond = [i]
            j = i
            while not re.search(r"\bthen\b", lines[j]) and j + 1 < len(lines):
                j += 1
                cond.append(j)
            tail = re.split(r"\bthen\b", lines[j], maxsplit=1)
            body = [tail[1]] if len(tail) > 1 and tail[1].strip() else []
            for nxt in lines[j + 1 : j + 20]:
                if re.match(r"^\s*(?:fi|else|elif)\b", nxt):
                    break
                body.append(nxt)
            if any(FAILS.search(b) for b in body):
                found.update(cond)
    return found

CONDITION = re.compile(r"^\s*(?:if|elif|while|until)\s")

def presence_checkers(bodies: dict[str, list[str]]) -> re.Pattern | None:
    """The functions that assert something is there: a check outside a
    condition (an `if [ -f ... ]` steering a cleanup asserts nothing) and
    not itself an absence."""
    names = []
    for fname, lines in bodies.items():
        negatives = negative_lines(lines)
        if any(
            i not in negatives and ASSERTION.search(line) and not CONDITION.match(line)
            for i, line in enumerate(lines)
        ):
            names.append(fname)
    return calls_of(names)

negative_only_tests: list[str] = []
for suite, (blocks, _) in parsed_suites.items():
    calls = presence_checkers(suite_bodies[suite])
    for name, lines in blocks:
        negatives = negative_lines(lines)
        if not negatives:
            continue
        positive = any(
            i not in negatives
            and (ASSERTION.search(line) or (calls is not None and calls.search(line)))
            for i, line in enumerate(lines)
        )
        if not positive:
            negative_only_tests.append(f"  - {suite}: {name}")

uncovered_routes: list[str] = []
stale_route_entries: list[str] = []
routes_by_scan = routes_by_suite = routes_gaps = 0
for path in disk_routes:
    entry = route_entries.get(path)
    found = route_suites[path]
    if entry is None:
        if found:
            routes_by_scan += 1
        elif route_silent[path]:
            uncovered_routes.append(
                f"  - {path} (requested by {'; '.join(route_silent[path])}, and no assertion reads the answer)"
            )
        else:
            uncovered_routes.append(f"  - {path}")
        continue
    if "owner" in entry:
        if entry["owner"] not in owners:
            bad_owners.append(f"  - route {path} owner={entry['owner']!r}")
        if found:
            stale_route_entries.append(
                f"  - {path} is requested by {', '.join(found)}: drop its `routes` line"
            )
        else:
            routes_gaps += 1
            tbd_rows.append(f"  - route {path} (owner: {entry['owner']})")
    else:
        for s in entry.get("suites") or []:
            if s not in known_suites:
                stale_suite_refs.append(f"  - route {path} references suite {s}")
        for ref in entry.get("elsewhere") or []:
            why = resolve_elsewhere(ref)
            if why:
                stale_suite_refs.append(f"  - route {path} elsewhere: {why}")
        if not entry.get("suites") and not entry.get("elsewhere"):
            bad_owners.append(f"  - route {path} lists neither suites, elsewhere nor an owner")
        else:
            routes_by_suite += 1
for path in sorted(set(route_entries) - set(disk_routes)):
    stale_route_entries.append(f"  - {path} is not an operation of openapi.json")

# ── Validate suite_profiles map ─────────────────────────────────────
suite_profiles_raw = matrix.get("suite_profiles") or {}
valid_profiles = {"pr", "datapath", "nightly", "manual"}
bad_profile_values: list[str] = []
for sid, prof in suite_profiles_raw.items():
    if prof not in valid_profiles:
        bad_profile_values.append(f"  - {sid} -> '{prof}'")

# A profile is only a promise if a job of the integration workflow lists it:
# a suite pinned to a profile no job asks for is a suite that runs nowhere,
# and a job that lists a profile but skips some of its suites by id hides the
# same thing one level down.
workflow_path = repo_root / ".github" / "workflows" / "integration.yml"
workflow_text = workflow_path.read_text() if workflow_path.exists() else ""
listed_profiles = set(re.findall(r"list-suites-by-profile\.sh --list (\w+)", workflow_text))
unselected_suites = sorted(
    f"  - {sid} -> '{prof}' (no job of integration.yml lists this profile)"
    for sid, prof in suite_profiles_raw.items()
    if prof in valid_profiles and prof not in listed_profiles
)
skipped_in_job = re.findall(r"deferred to nightly|requires kernel/root", workflow_text)
if skipped_in_job:
    unselected_suites.append(
        "  - integration.yml skips suites of a listed profile by id: move them to the profile that runs them"
    )

# A row's `profile` is read as the trigger its verdict comes from, so it must
# be the profile of one of its suites: a row saying `pr` whose suites all run
# nightly promises a pull-request verdict nobody gives.
row_profile_lies: list[str] = []
for row in rows:
    pinned = {
        suite_profiles_raw[str(s)]
        for s in row.get("suites") or []
        if str(s) in suite_profiles_raw
    }
    if pinned and row.get("profile") not in pinned:
        row_profile_lies.append(
            f"  - {row.get('kind')}/{row.get('feature')}: profile '{row.get('profile')}', "
            f"its suites run on {sorted(pinned)}"
        )

suite_profile_keys = {str(k) for k in suite_profiles_raw}
missing_profile_for_suite = sorted(known_suites - suite_profile_keys)
extra_profile_for_suite = sorted(suite_profile_keys - known_suites)

# ── Report ──────────────────────────────────────────────────────────
def banner(t: str) -> None:
    print(f"\n== {t} ==")

print("Coverage audit - tests/integration/coverage-matrix.yaml")
print(f"  eBPF programs on disk : {len(disk_ebpf)}")
print(f"  CLI subcommands       : {len(disk_cli)}")
print(f"  Domain modules        : {len(disk_domains)} (skipped: {sorted(skip_domains)})")
print(f"  Capabilities          : {len(disk_capabilities)}")
print(f"  API operations        : {len(disk_routes)}")
print(f"  Matrix rows total     : {len(rows)}")
print(f"  Known suites on disk  : {len(known_suites)}")

failed = False
if dups:
    banner("DUPLICATE matrix rows (same kind+feature)")
    print("\n".join(f"  - {d}" for d in dups))
    failed = True
if missing:
    banner("MISSING matrix rows (on disk but no row)")
    print("\n".join(missing))
    failed = True
if extra:
    banner("EXTRA matrix rows (row exists but not on disk)")
    print("\n".join(extra))
    failed = True
if stale_suite_refs:
    banner("STALE suite references (suite id not under suites/)")
    print("\n".join(stale_suite_refs))
    failed = True

if unrun_in_notes:
    banner("Notes hiding a gap (a behaviour no suite runs, outside `matrix_gap_ceiling`)")
    print("\n".join(unrun_in_notes))
    failed = True
if tautologies:
    banner("Assertions true for any answer (`\"${x:-0}\" -ge 0`)")
    print("\n".join(tautologies))
    failed = True
if negative_only_tests:
    banner("Tests whose only checks are an absence (they pass on a dead service)")
    print("\n".join(negative_only_tests))
    failed = True
if unwritten_log_lines:
    banner("Log sentences a suite waits for that no code writes")
    print("\n".join(unwritten_log_lines))
    failed = True
if not isinstance(matrix_gap_ceiling, int):
    banner("`matrix_gap_ceiling` is missing from coverage-matrix.yaml")
    failed = True
elif len(matrix_gaps) != matrix_gap_ceiling:
    banner(
        f"{len(matrix_gaps)} rows carry a `gap`, matrix_gap_ceiling is {matrix_gap_ceiling}: "
        + ("a new hole, cover it or count it" if len(matrix_gaps) > matrix_gap_ceiling else "lower the ceiling with the fix")
    )
    failed = True
if matrix_gaps:
    banner(f"Behaviours no suite runs ({len(matrix_gaps)} rows, ceiling {matrix_gap_ceiling})")
    print("\n".join(matrix_gaps))

if bad_owners:
    banner("GAPS with no owner (owner must be a key of `owners`)")
    print("\n".join(bad_owners))
    failed = True
if uncovered_routes:
    banner("UNCOVERED routes (no suite requests them, no `routes` line)")
    print("\n".join(uncovered_routes))
    failed = True
if stale_route_entries:
    banner("STALE `routes` lines")
    print("\n".join(stale_route_entries))
    failed = True
if len(disk_routes) < ROUTES_FLOOR:
    banner(f"{len(disk_routes)} operations read from openapi.json, below the floor of {ROUTES_FLOOR}")
    failed = True
if not isinstance(routes_gap_ceiling, int):
    banner("`routes_gap_ceiling` is missing from coverage-matrix.yaml")
    failed = True
elif routes_gaps != routes_gap_ceiling:
    banner(
        f"{routes_gaps} routes wait on an owner, routes_gap_ceiling is {routes_gap_ceiling}: "
        + ("a new hole, cover it or own it" if routes_gaps > routes_gap_ceiling else "lower the ceiling with the fix")
    )
    failed = True

if bad_profile_values:
    banner("INVALID suite_profiles values (allowed: pr | datapath | nightly | manual)")
    print("\n".join(bad_profile_values))
    failed = True
if missing_profile_for_suite:
    banner("MISSING suite_profiles entries (suite on disk, no profile pin)")
    print("\n".join(f"  - {s}" for s in missing_profile_for_suite))
    failed = True
if unselected_suites:
    banner("Suites no job of integration.yml runs")
    print("\n".join(unselected_suites))
    failed = True
if row_profile_lies:
    banner("Rows naming a profile none of their suites runs on")
    print("\n".join(row_profile_lies))
    failed = True
if extra_profile_for_suite:
    banner("EXTRA suite_profiles entries (profile pin, no suite on disk)")
    print("\n".join(f"  - {s}" for s in extra_profile_for_suite))
    failed = True

if unverified_elsewhere:
    banner("Suites in a sibling not checked out here (not verified)")
    print("\n".join(f"  - {r}" for r in sorted(set(unverified_elsewhere))))

if tbd_rows:
    banner(f"No suite yet ({len(tbd_rows)} rows and routes, each with its owner)")
    print("\n".join(tbd_rows))

# ── Markdown render ─────────────────────────────────────────────────
def render_table(kind: str, header: str, disk: list[str]) -> str:
    out = [f"#### {header}", ""]
    out.append("| Feature | Suites | Topology | Kernel | Profile | Notes |")
    out.append("|---|---|---|---|---|---|")
    bucket = by_kind.get(kind, {})
    for feat in sorted(disk):
        row = bucket.get(feat)
        if row is None:
            out.append(f"| `{feat}` | _MISSING_ | - | - | - | - |")
            continue
        suites = row.get("suites") or []
        if suites == ["TBD"]:
            suites_s = f"No suite yet ({row.get('owner', '?')})"
        else:
            suites_s = ", ".join(suites + (row.get("elsewhere") or [])) or "-"
        out.append(
            f"| `{feat}` "
            f"| {suites_s} "
            f"| {row.get('topology', '-')} "
            f"| {row.get('kernel_min', '-')} "
            f"| {row.get('profile', '-')} "
            f"| {row.get('notes', '')} |"
        )
    out.append("")
    return "\n".join(out)

def render_routes() -> str:
    out = [f"#### API operations ({len(disk_routes)})", ""]
    out.append("| Operation | Suites |")
    out.append("|---|---|")
    for path in disk_routes:
        entry = route_entries.get(path) or {}
        found = route_suites.get(path) or []
        if found:
            cell = ", ".join(found)
        elif "owner" in entry:
            cell = f"No suite yet ({entry['owner']})"
        else:
            cell = ", ".join(entry.get("suites") or []) or "_MISSING_"
        out.append(f"| `{path}` | {cell} |")
    out.append("")
    return "\n".join(out)

rendered_block = "\n".join(
    [
        "<!-- coverage:start -->",
        "<!-- AUTO-GENERATED by tests/integration/scripts/audit-coverage.sh --render. Do not edit by hand. -->",
        "",
        "_Generated from `coverage-matrix.yaml`. Run `scripts/audit-coverage.sh --render` after adding/removing a feature._",
        "",
        render_table("ebpf_program", f"eBPF programs ({len(disk_ebpf)})", disk_ebpf),
        render_table("cli_subcommand", f"CLI subcommands ({len(disk_cli)})", disk_cli),
        render_table("domain_module", f"Domain modules ({len(disk_domains)})", disk_domains),
        render_table("capability", f"Capabilities above the floor ({len(disk_capabilities)})", disk_capabilities),
        render_routes(),
        "<!-- coverage:end -->",
    ]
)

def splice_block(text: str, block: str) -> tuple[str, bool]:
    pat = re.compile(
        r"<!-- coverage:start -->.*?<!-- coverage:end -->",
        re.DOTALL,
    )
    if not pat.search(text):
        return text, False
    return pat.sub(block, text, count=1), True

if mode == "--render":
    if not readme_path.exists():
        sys.stderr.write(f"README missing: {readme_path}\n")
        sys.exit(2)
    text = readme_path.read_text()
    new_text, found = splice_block(text, rendered_block)
    if not found:
        sys.stderr.write(
            "no <!-- coverage:start --> ... <!-- coverage:end --> markers in README\n"
        )
        sys.exit(2)
    if new_text != text:
        readme_path.write_text(new_text)
        print(f"\nREADME coverage block updated: {readme_path}")
    else:
        print("\nREADME coverage block already up-to-date")

elif mode == "--check-render":
    if not readme_path.exists():
        sys.stderr.write(f"README missing: {readme_path}\n")
        sys.exit(2)
    text = readme_path.read_text()
    new_text, found = splice_block(text, rendered_block)
    if not found:
        sys.stderr.write(
            "no <!-- coverage:start --> ... <!-- coverage:end --> markers in README\n"
        )
        sys.exit(2)
    if new_text != text:
        sys.stderr.write(
            "README coverage block is stale - run "
            "`tests/integration/scripts/audit-coverage.sh --render` and commit.\n"
        )
        failed = True
    else:
        print("\nREADME coverage block is up-to-date")

if status_only_tests:
    banner(f"Status only ({len(status_only_tests)} tests whose only check is a status code, for a reader to judge)")
    print("\n".join(status_only_tests))

if failed:
    sys.exit(1)
# The matrix half in the same form: a row is a surface a suite runs, and the
# rows carrying a `gap` are behaviours of it no suite runs yet, held to
# `matrix_gap_ceiling`. Printed before the routes line, which stays last.
print(
    f"\nebpfsentinel/matrix: {len(rows)} surfaces, 0 by scan, "
    f"{len(rows) - len(matrix_gaps)} by suite, 0 by reason, {len(matrix_gaps)} gaps "
    f"(ceiling {matrix_gap_ceiling})"
)
# The routes half of this audit in the standard form the meta runner
# `scripts/audit-surfaces.sh` collects: no `routes` line has a reason, and the
# lines naming an owner are the gaps.
print(
    f"ebpfsentinel/routes: {len(disk_routes)} surfaces, {routes_by_scan} by scan, "
    f"{routes_by_suite} by suite, 0 by reason, {routes_gaps} gaps (ceiling {routes_gap_ceiling})"
)
sys.exit(0)
PY
