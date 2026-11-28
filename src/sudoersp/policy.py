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
_GLOB_CHARS = frozenset("*?[")
_ENV_TAKE_NEXT = frozenset(("-u", "-C"))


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
    lines = []
    for raw in sections[name]:
        stripped = raw.strip()
        if stripped.startswith(_INCLUDE_PREFIX):
            target = stripped[len(_INCLUDE_PREFIX):].strip()
            # Includes expand in place, in written order; repeated includes
            # expand repeatedly.
            lines.extend(_flatten(target, sections, tuple(stack) + (name,)))
        else:
            lines.append((name, raw))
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
    """Resolve aliases before comparison, expanding nested aliases in order."""
    visited = tuple(seen or ())
    resolved: List[str] = []
    bucket = table.get(kind) or {}
    for token in tokens:
        token = str(token)
        if token in visited:
            # Alias cycle: treat the name as a literal instead of looping.
            resolved.append(token)
            continue
        if token in bucket:
            resolved.extend(_expand_tokens(bucket[token], table, kind, visited + (token,)))
        else:
            resolved.append(token)
    return resolved


def check_tags(rule: Mapping[str, Any]) -> Dict[str, bool]:
    """Return the effective tag state of one rule.

    Tags take effect left to right; a later PASSWD revokes an earlier NOPASSWD.
    """
    state = {"nopasswd": False, "noexec": False, "setenv": False, "log_input": False}
    for raw in rule.get("tags") or []:
        name = str(raw).upper()
        if name not in TAG_NAMES:
            raise ValueError("unknown tag: " + str(raw))
        if name == "NOPASSWD":
            state["nopasswd"] = True
        elif name == "PASSWD":
            state["nopasswd"] = False
        elif name == "NOEXEC":
            state["noexec"] = True
        elif name == "SETENV":
            state["setenv"] = True
        elif name == "LOG_INPUT":
            state["log_input"] = True
    return state


def _has_glob(text: str) -> bool:
    return any(char in _GLOB_CHARS for char in text)


def _glob_regex(pattern: str, sep_restricted: bool) -> "re.Pattern[str]":
    """Translate a sudoers glob to an anchored regular expression.

    When ``sep_restricted`` is true, ``*`` and ``?`` never match a path
    separator, so globs cannot cross directory boundaries.
    """
    star = "[^/]*" if sep_restricted else ".*"
    question = "[^/]" if sep_restricted else "."
    pieces = ["^"]
    i = 0
    length = len(pattern)
    while i < length:
        char = pattern[i]
        if char == "*":
            pieces.append(star)
            i += 1
        elif char == "?":
            pieces.append(question)
            i += 1
        elif char == "[":
            end = i + 1
            if end < length and pattern[end] in ("!", "^"):
                end += 1
            if end < length and pattern[end] == "]":
                end += 1
            while end < length and pattern[end] != "]":
                end += 1
            if end >= length:
                pieces.append(re.escape("["))
                i += 1
            else:
                body = pattern[i + 1:end]
                if body[:1] in ("!", "^"):
                    body = "^" + body[1:]
                pieces.append("[" + body + "]")
                i = end + 1
        else:
            pieces.append(re.escape(char))
            i += 1
    pieces.append("$")
    return re.compile("".join(pieces))


def _spec_matches(spec: str, argv: Sequence[str]) -> bool:
    spec = spec.strip()
    if not spec:
        # An empty command specification never matches.
        return False
    if not argv:
        # An empty argv vector never matches.
        return False
    program = str(argv[0])
    if spec == "ALL":
        return True
    if spec.endswith("/"):
        # Directory specification: only direct files inside that directory,
        # never crossing a path separator.
        if not program.startswith(spec):
            return False
        tail = program[len(spec):]
        return bool(tail) and "/" not in tail
    parts = spec.split(None, 1)
    pattern = parts[0]
    # Commands match by absolute path only.
    if not pattern.startswith("/") or not program.startswith("/"):
        return False
    if _has_glob(pattern):
        if _glob_regex(pattern, sep_restricted=True).match(program) is None:
            return False
    elif pattern != program:
        return False
    if len(parts) == 1:
        # Plain command with no argument specification requires an empty
        # argument vector.
        return len(argv) == 1
    arg_pattern = parts[1]
    if not arg_pattern:
        return len(argv) == 1
    args = [str(token) for token in argv[1:]]
    if _has_glob(arg_pattern):
        # Only an explicit wildcard relaxes argument matching.
        return _glob_regex(arg_pattern, sep_restricted=False).match(" ".join(args)) is not None
    # A plain specification requires the argument vectors to be exactly equal.
    return arg_pattern.split() == args


def match_command(rule: Mapping[str, Any], argv: Sequence[str], policy: Optional[Mapping[str, Any]] = None):
    """Match one argv vector against the command list of a rule."""
    options = _policy(policy)
    argv = list(argv or [])
    if not argv:
        return {"matched": False, "spec": None, "reason": "empty-argv"}
    for token in argv:
        text = str(token)
        if any(char in options["metachars"] for char in text):
            return {"matched": False, "spec": None, "reason": "metachar"}
    found = None
    for spec in rule.get("commands") or []:
        text = str(spec)
        if not text.strip():
            continue
        if _spec_matches(text, argv):
            found = text
    if found is None:
        return {"matched": False, "spec": None, "reason": "no-match"}
    return {"matched": True, "spec": found, "reason": "ok"}


def _basename(path: str) -> str:
    return str(path).rsplit("/", 1)[-1]


def _program_names(argv: Sequence[str], policy: Mapping[str, Any]) -> List[str]:
    """All program names reachable from argv, unwrapping known wrappers.

    NOEXEC applies to the subcommand a wrapper starts, so walk through
    env/xargs/nohup and collect every program name on the way.
    """
    names: List[str] = []
    idx = 0
    consumed: set = set()
    while idx < len(argv):
        name = _basename(argv[idx])
        names.append(name)
        if name not in policy["wrappers"] or name in consumed:
            break
        consumed.add(name)
        idx += 1
        if name == "env":
            while idx < len(argv):
                arg = str(argv[idx])
                if arg == "--":
                    idx += 1
                    break
                if arg in _ENV_TAKE_NEXT:
                    idx += 2
                    continue
                if arg.startswith("-") or "=" in arg:
                    idx += 1
                    continue
                break
        elif name == "xargs":
            while idx < len(argv) and str(argv[idx]).startswith("-"):
                idx += 1
        # nohup: the next token is the wrapped command.
    return names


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
            # Keep scanning: the last matching rule in the file wins.
            chosen = (entry, checked)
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
    """Evaluate independent items, each with its own rules.

    Items never share state: every item is evaluated on its own and a hit or
    miss from one item cannot influence the next.
    """
    results: List[Dict[str, Any]] = []
    for item in items:
        results.append(
            evaluate(
                item.get("user"),
                item.get("host"),
                item.get("argv") or [],
                item.get("rules") or [],
                item.get("policy"),
            )
        )
    return results
