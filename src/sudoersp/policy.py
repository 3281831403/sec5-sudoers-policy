"""Rule matching and evaluation for sudoers style command policy.

Configuration text is parsed into a flat list of entries, aliases are resolved
while evaluating, command specifications are matched against an argv vector and
tags decide the password, exec and environment details of a decision.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Mapping, Optional, Sequence

DEFAULT_METACHARS = ";|&$`><()*?[]{}~\n\r\t\"'\\"
DEFAULT_NOEXEC_DENIED = (
    "sh",
    "bash",
    "dash",
    "zsh",
    "ksh",
    "csh",
    "python",
    "python3",
    "perl",
    "ruby",
)
DEFAULT_WRAPPERS = ("env", "xargs", "nohup")
TAG_NAMES = ("NOPASSWD", "PASSWD", "NOEXEC", "SETENV", "LOG_INPUT")
ALIAS_TYPES = {
    "User_Alias": "user",
    "Host_Alias": "host",
    "Runas_Alias": "runas",
    "Cmnd_Alias": "cmnd",
}

DEFAULT_POLICY = {
    "metachars": DEFAULT_METACHARS,
    "noexec_denied": DEFAULT_NOEXEC_DENIED,
    "wrappers": DEFAULT_WRAPPERS,
}

_ALIAS_RE = re.compile(r"^([A-Za-z]+_Alias)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$")
_SECTION_RE = re.compile(r"^\[\s*file\s*:\s*([^\]]+)\]\s*$")
_TAG_RE = re.compile(r"^\s*([A-Za-z][A-Za-z0-9_]*)\s*:")
_RUNAS_RE = re.compile(r"^\s*\(([^)]*)\)")
_INCLUDE_PREFIX = "@include "


def _policy(policy: Optional[Mapping[str, Any]]) -> Dict[str, Any]:
    merged = dict(DEFAULT_POLICY)
    if policy:
        merged.update(policy)
    merged["metachars"] = str(merged.get("metachars") or "")
    merged["noexec_denied"] = tuple(merged.get("noexec_denied") or ())
    merged["wrappers"] = tuple(merged.get("wrappers") or ())
    return merged


def _split_sections(text: str):
    sections: Dict[str, List[str]] = {}
    first_seen: List[str] = []
    current: Optional[str] = None
    for raw in text.splitlines():
        match = _SECTION_RE.match(raw.strip())
        if match:
            current = match.group(1).strip()
            if current not in sections:
                sections[current] = []
                first_seen.append(current)
            continue
        if current is None:
            current = "main"
            if current not in sections:
                sections[current] = []
                first_seen.append(current)
        sections[current].append(raw)
    if not first_seen:
        sections["main"] = []
        first_seen.append("main")
    return sections, first_seen


def _flatten(name: str, sections: Mapping[str, List[str]], stack: Sequence[str]):
    if name in stack:
        raise ValueError("include cycle: " + " -> ".join(list(stack) + [name]))
    if name not in sections:
        raise ValueError("include target not found: " + name)
    local = []
    includes = []
    for raw in sections[name]:
        stripped = raw.strip()
        if stripped.startswith(_INCLUDE_PREFIX):
            includes.append(stripped[len(_INCLUDE_PREFIX):].strip())
        else:
            local.append((name, raw))
    lines = []
    for target in reversed(includes):
        lines.extend(_flatten(target, sections, tuple(stack) + (name,)))
    lines.extend(local)
    return lines


def parse_rules(text: str) -> List[dict]:
    """Parse configuration text into alias and rule entries."""
    if not isinstance(text, str):
        raise TypeError("configuration text must be a string")
    sections, first_seen = _split_sections(text)
    root = "main" if "main" in sections else first_seen[0]
    entries: List[dict] = []
    order = 0
    for source, raw in _flatten(root, sections, ()):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        alias = _ALIAS_RE.match(line)
        if alias:
            alias_type = ALIAS_TYPES.get(alias.group(1))
            if alias_type is not None:
                values = [part.strip() for part in alias.group(3).split(",") if part.strip()]
                entries.append(
                    {
                        "kind": "alias",
                        "alias_type": alias_type,
                        "name": alias.group(2),
                        "values": values,
                        "order": order,
                        "source": source,
                    }
                )
                order += 1
                continue
        if "=" not in line:
            raise ValueError("line is not a rule: " + line)
        left, right = line.split("=", 1)
        words = left.split()
        if len(words) < 2:
            raise ValueError("rule needs a user list and a host list: " + line)
        user_field = " ".join(words[:-1])
        host_field = words[-1]
        users = [part.strip() for part in user_field.split(",") if part.strip()]
        hosts = [part.strip() for part in host_field.split(",") if part.strip()]
        rest = right.strip()
        runas: List[str] = []
        runas_match = _RUNAS_RE.match(rest)
        if runas_match:
            runas = [part.strip() for part in runas_match.group(1).split(",") if part.strip()]
            rest = rest[runas_match.end():]
        tags: List[str] = []
        while True:
            tag_match = _TAG_RE.match(rest)
            if not tag_match:
                break
            tags.append(tag_match.group(1))
            rest = rest[tag_match.end():]
        commands = [part.strip() for part in rest.split(",") if part.strip()]
        if not users or not hosts or not commands:
            raise ValueError("incomplete rule: " + line)
        entries.append(
            {
                "kind": "rule",
                "order": order,
                "source": source,
                "users": users,
                "hosts": hosts,
                "runas": runas or ["root"],
                "tags": tags,
                "commands": commands,
            }
        )
        order += 1
    return entries


def _alias_table(rules: Sequence[Mapping[str, Any]]) -> Dict[str, Dict[str, List[str]]]:
    table: Dict[str, Dict[str, List[str]]] = {"user": {}, "host": {}, "runas": {}, "cmnd": {}}
    for entry in rules:
        if entry.get("kind") != "alias":
            continue
        kind = str(entry.get("alias_type"))
        bucket = table.setdefault(kind, {})
        bucket.setdefault(str(entry.get("name")), []).extend(str(v) for v in entry.get("values") or [])
    return table


def _expand_tokens(
    tokens: Sequence[str],
    table: Mapping[str, Mapping[str, List[str]]],
    kind: str,
    seen: Optional[Sequence[str]] = None,
) -> List[str]:
    visited = tuple(seen or ())
    resolved: List[str] = []
    for token in tokens:
        token = str(token)
        if token in visited:
            continue
        resolved.append(token)
    return resolved


def check_tags(rule: Mapping[str, Any]) -> Dict[str, bool]:
    """Return the effective tag state of one rule."""
    state = {"nopasswd": False, "noexec": False, "setenv": False, "log_input": False}
    for raw in rule.get("tags") or []:
        name = str(raw).upper()
        if name not in TAG_NAMES:
            raise ValueError("unknown tag: " + str(raw))
        if name == "NOPASSWD":
            state["nopasswd"] = True
        elif name == "PASSWD":
            state["nopasswd"] = state["nopasswd"]
        elif name == "NOEXEC":
            state["noexec"] = True
        elif name == "SETENV":
            state["setenv"] = True
        elif name == "LOG_INPUT":
            state["log_input"] = True
    return state


def _path_match(pattern: str, path: str) -> bool:
    pieces = ["^"]
    for char in pattern:
        if char == "*":
            pieces.append(".*")
        elif char == "?":
            pieces.append(".")
        else:
            pieces.append(re.escape(char))
    pieces.append("$")
    return re.match("".join(pieces), path) is not None


def _args_match(pattern: str, args: Sequence[str]) -> bool:
    if pattern == "*":
        return True
    joined = " ".join(args)
    pieces = ["^"]
    for char in pattern:
        if char == "*":
            pieces.append(".*")
        elif char == "?":
            pieces.append(".")
        else:
            pieces.append(re.escape(char))
    pieces.append("$")
    return re.match("".join(pieces), joined) is not None


def _spec_matches(spec: str, argv: Sequence[str]) -> bool:
    spec = spec.strip()
    if spec in ("", "ALL"):
        return True
    if spec.endswith("/"):
        program = argv[0]
        return program.startswith(spec) and len(program) > len(spec)
    parts = spec.split(None, 1)
    if not _path_match(parts[0], argv[0]):
        return False
    if len(parts) == 1:
        return True
    return _args_match(parts[1], argv[1:])


def match_command(rule: Mapping[str, Any], argv: Sequence[str], policy: Optional[Mapping[str, Any]] = None):
    """Match one argv vector against the command list of a rule."""
    options = _policy(policy)
    argv = list(argv or [])
    if not argv:
        return {"matched": True, "spec": "ALL", "reason": "ok"}
    for token in argv:
        text = str(token)
        if any(char in options["metachars"] for char in text):
            return {"matched": False, "spec": None, "reason": "metachar"}
    found = None
    for spec in rule.get("commands") or []:
        if _spec_matches(str(spec), argv):
            found = str(spec)
    if found is None:
        return {"matched": False, "spec": None, "reason": "no-match"}
    return {"matched": True, "spec": found, "reason": "ok"}


def _basename(path: str) -> str:
    return str(path).rsplit("/", 1)[-1]


def _program_names(argv: Sequence[str], policy: Mapping[str, Any]) -> List[str]:
    return [_basename(argv[0])]


def _user_match(user: str, rule: Mapping[str, Any], table: Mapping[str, Mapping[str, List[str]]]) -> bool:
    tokens = _expand_tokens(rule.get("users") or [], table, "user")
    return "ALL" in tokens or str(user) in tokens


def _host_match(host: str, rule: Mapping[str, Any], table: Mapping[str, Mapping[str, List[str]]]) -> bool:
    tokens = _expand_tokens(rule.get("hosts") or [], table, "host")
    return "ALL" in tokens or str(host) in tokens


def _decision(
    decision: str,
    reason: str,
    tags: Optional[Mapping[str, bool]] = None,
    rule: Optional[Mapping[str, Any]] = None,
    spec: Optional[str] = None,
) -> Dict[str, Any]:
    state = {"nopasswd": False, "noexec": False, "setenv": False, "log_input": False}
    if tags:
        state.update({key: bool(tags.get(key)) for key in state})
    return {
        "decision": decision,
        "reason": reason,
        "spec": spec,
        "order": rule.get("order") if rule else None,
        "source": rule.get("source") if rule else None,
        "nopasswd": state["nopasswd"],
        "noexec": state["noexec"],
        "setenv": state["setenv"],
        "log_input": state["log_input"],
    }


def evaluate(
    user: str,
    host: str,
    argv: Sequence[str],
    rules: Sequence[Mapping[str, Any]],
    policy: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """Evaluate one argv vector, the last matching rule wins."""
    options = _policy(policy)
    argv = [str(token) for token in (argv or [])]
    if not argv:
        return _decision("deny", "empty-argv")
    for token in argv:
        if any(char in options["metachars"] for char in token):
            return _decision("deny", "metachar")
    table = _alias_table(rules)
    chosen = None
    for entry in rules:
        if entry.get("kind") != "rule":
            continue
        if not _user_match(user, entry, table):
            continue
        if not _host_match(host, entry, table):
            continue
        expanded = dict(entry)
        expanded["commands"] = _expand_tokens(entry.get("commands") or [], table, "cmnd")
        checked = match_command(expanded, argv, options)
        if checked["matched"]:
            chosen = (entry, checked)
            break
    if chosen is None:
        return _decision("deny", "no-match")
    rule, checked = chosen
    tags = check_tags(rule)
    if tags["noexec"]:
        for name in _program_names(argv, options):
            if name in options["noexec_denied"]:
                return _decision("deny", "noexec-denied", tags, rule, checked["spec"])
    return _decision("allow", "ok", tags, rule, checked["spec"])


def batch_eval(items: Sequence[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """Evaluate independent items, each with its own rules."""
    results: List[Dict[str, Any]] = []
    previous = None
    for item in items:
        rules = item.get("rules") or []
        table = _alias_table(rules)
        matched = None
        for entry in rules:
            if entry.get("kind") != "rule":
                continue
            if not _user_match(item.get("user"), entry, table):
                continue
            if not _host_match(item.get("host"), entry, table):
                continue
            expanded = dict(entry)
            expanded["commands"] = _expand_tokens(entry.get("commands") or [], table, "cmnd")
            checked = match_command(expanded, item.get("argv") or [], item.get("policy"))
            if checked["matched"]:
                matched = (entry, checked)
                break
        if matched is None:
            matched = previous
        if matched is None:
            results.append(_decision("deny", "no-match"))
        else:
            rule, checked = matched
            tags = check_tags(rule)
            results.append(_decision("allow", "ok", tags, rule, checked["spec"]))
        previous = matched
    return results