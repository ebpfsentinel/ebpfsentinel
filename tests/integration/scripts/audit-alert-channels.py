"""Every gRPC method is called and every alert channel delivers in a suite.

Two inventories, read off the code and the contracts it publishes:

- `grpc_method`: every `rpc` of every service the agent serves, as
  `<Service>/<Method>`, read from `proto/ebpfsentinel/**/*.proto` (the CRI
  proto under `proto/cri/` is one the agent dials, not one it serves).
- `channel`: every way an alert leaves the agent. The route destinations are
  the variants of `AlertDestination` in `crates/domain/src/alert/entity.rs`,
  lowercased (`email`, `webhook`, `otlp`, `log`); `grpc` is there when an
  `rpc` returns `stream AlertEvent`; `sse` and `rest` are there when
  `openapi.json` carries `/api/v1/alerts/stream` and `GET /api/v1/alerts`.

The evidence is a line of `tests/integration/suites/*.bats` or
`tests/integration/lib/*.bash` (comment lines aside):

- `grpc_method`: the suite calls `<Service>/<Method>`.
- `channel`: the suite reads what the channel delivered: the webhook
  receiver, the SMTP sink, an OTLP sink, the log sender's line, the SSE
  route, the alerts API, the `StreamAlerts` method.

What no scan sees lives in `alert-channels.toml` beside the suites, one table
per kind (`grpc_method`, `channel`), one line per surface, carrying exactly
one of `suites` (suites that reach it another way, each of which must exist
and still name the surface), `reason` (no evidence can stand behind it) or
`gap` (it should have evidence and does not yet). The number of `gap` lines
equals the top-level `gap_ceiling`. A line for a surface the scan sees, or
for one the code no longer has, fails. The last line printed is the summary
the meta runner `scripts/audit-surfaces.sh` collects.
"""

from __future__ import annotations

import json
import re
import sys
import tomllib
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
INTEGRATION = REPO / "tests/integration"
MANIFEST = INTEGRATION / "alert-channels.toml"
GATE = "ebpfsentinel/alert-channels"
KINDS = ("grpc_method", "channel")
FLOORS = {"grpc_method": 1, "channel": 7}

# What a suite line reads when it reads a channel's delivery.
CHANNEL_EVIDENCE = {
    "webhook": r"\bwebhook-receiver\.py\b",
    "email": r"\bsmtp-sink\.py\b",
    "otlp": r"\botlp(?:-grpc)?-sink\.py\b",
    "log": r"alert sent to log|\balert_id\\?\"\s*:",
    "sse": r"/api/v1/alerts/stream\b",
    "rest": r"\b(?:wait_for_alert|api_get\s+\"?/api/v1/alerts)(?![/A-Za-z0-9_-])",
    "grpc": r"\bAlertStreamService/StreamAlerts\b",
}

def uncommented(text: str) -> str:
    return "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))

def proto_text(path: Path) -> str:
    return re.sub(r"//[^\n]*", "", path.read_text())

def grpc_methods() -> tuple[set[str], bool]:
    """The methods the agent serves, and whether one streams alerts."""
    methods: set[str] = set()
    streams_alerts = False
    for path in sorted((REPO / "proto/ebpfsentinel").rglob("*.proto")):
        text = proto_text(path)
        for service, body in re.findall(r"\bservice\s+(\w+)\s*\{(.*?)\n\}", text, re.S):
            for method, returns in re.findall(r"\brpc\s+(\w+)\s*\([^)]*\)\s*returns\s*\(([^)]*)\)", body):
                methods.add(f"{service}/{method}")
                if re.fullmatch(r"\s*stream\s+(?:\w+\.)*AlertEvent\s*", returns):
                    streams_alerts = True
    return methods, streams_alerts

def destinations() -> set[str]:
    text = (REPO / "crates/domain/src/alert/entity.rs").read_text()
    m = re.search(r"pub enum AlertDestination\s*\{(.*?)\n\}", text, re.S)
    if not m:
        return set()
    body = re.sub(r"\{[^{}]*\}", "", re.sub(r"//[^\n]*|#\[[^\]]*\]", "", m.group(1)))
    return {v.lower() for v in re.findall(r"^\s*([A-Z]\w*)\s*,?\s*$", body, re.M)}

def channels(streams_alerts: bool) -> set[str]:
    found = destinations()
    if streams_alerts:
        found.add("grpc")
    paths = json.loads((REPO / "openapi.json").read_text()).get("paths", {})
    if "get" in paths.get("/api/v1/alerts/stream", {}):
        found.add("sse")
    if "get" in paths.get("/api/v1/alerts", {}):
        found.add("rest")
    return found

def suite_texts() -> dict[str, str]:
    texts = {}
    for path in sorted((INTEGRATION / "suites").glob("*.bats")):
        texts[path.name.split("-")[0]] = uncommented(path.read_text())
    return texts

def helper_texts() -> list[str]:
    return [uncommented(p.read_text()) for p in sorted((INTEGRATION / "lib").glob("*.bash"))]

def method_seen(name: str, text: str) -> bool:
    return bool(re.search(r"(?<![A-Za-z0-9_])" + re.escape(name) + r"(?![A-Za-z0-9_])", text))

def channel_seen(name: str, text: str) -> bool:
    rx = CHANNEL_EVIDENCE.get(name)
    return bool(rx and re.search(rx, text))

def main() -> int:
    methods, streams_alerts = grpc_methods()
    inventory = {"grpc_method": methods, "channel": channels(streams_alerts)}
    failures: list[str] = []
    for kind, floor in FLOORS.items():
        if len(inventory[kind]) < floor:
            failures.append(f"read {len(inventory[kind])} {kind}s, floor {floor}: the scanner no longer reads the code")
    for name in sorted(inventory["channel"] - set(CHANNEL_EVIDENCE)):
        failures.append(f"channel {name}: no evidence pattern says what a suite reads of it, add one to CHANNEL_EVIDENCE")
    suites = suite_texts()
    texts = list(suites.values()) + helper_texts()
    seen_by = {"grpc_method": method_seen, "channel": channel_seen}

    manifest = tomllib.loads(MANIFEST.read_text())
    ceiling = manifest.get("gap_ceiling")
    if not isinstance(ceiling, int):
        failures.append("alert-channels.toml has no integer gap_ceiling")
    for key in manifest:
        if key not in KINDS and key != "gap_ceiling":
            failures.append(f"alert-channels.toml: unknown table [{key}]")

    by_scan = by_suite = by_reason = 0
    gaps: list[str] = []
    for kind in KINDS:
        lines = manifest.get(kind, {})
        for name in sorted(set(lines) - inventory[kind]):
            failures.append(f'[{kind}."{name}"]: the code has no such {kind}, drop the line')
        for name in sorted(inventory[kind]):
            line = lines.get(name)
            if any(seen_by[kind](name, t) for t in texts):
                if line is not None:
                    failures.append(f'[{kind}."{name}"]: covered by the scan, drop the line')
                by_scan += 1
                continue
            if line is None:
                failures.append(f"{kind} {name}: no suite reaches it and alert-channels.toml does not list it")
                continue
            given = [k for k in ("suites", "reason", "gap") if k in line]
            if len(given) != 1 or set(line) != set(given):
                failures.append(f'[{kind}."{name}"]: carries {sorted(line)}, needs exactly one of suites, reason, gap')
                continue
            if given[0] == "suites":
                ok = True
                for number in line["suites"]:
                    text = suites.get(str(number))
                    if text is None:
                        failures.append(f'[{kind}."{name}"]: suite {number} does not exist')
                        ok = False
                    elif name not in text:
                        failures.append(f'[{kind}."{name}"]: suite {number} no longer names {name}')
                        ok = False
                by_suite += ok
            elif given[0] == "reason":
                by_reason += 1
            else:
                gaps.append(f"gap: {kind} {name}: {line['gap']}")

    if isinstance(ceiling, int) and len(gaps) != ceiling:
        failures.append(f"{len(gaps)} gaps but gap_ceiling is {ceiling}: set it to the count")
    for gap in gaps:
        print(gap)
    if failures:
        for failure in failures:
            print(f"FAIL {failure}", file=sys.stderr)
        print(f"{GATE}: {len(failures)} failures", file=sys.stderr)
        return 1
    total = sum(len(v) for v in inventory.values())
    print(
        f"{GATE}: {total} surfaces, {by_scan} by scan, {by_suite} by suite, "
        f"{by_reason} by reason, {len(gaps)} gaps (ceiling {ceiling})"
    )
    return 0

if __name__ == "__main__":
    sys.exit(main())
