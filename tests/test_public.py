"""Public smoke tests for sudoers style policy evaluation."""

from __future__ import annotations

from sudoersp import batch_eval, check_tags, evaluate, match_command, parse_rules

INCLUDE_TEXT = (
    "[file: main]\n"
    "alice ALL = (root) NOPASSWD: /bin/true\n"
    "@include late\n"
    "bob ALL = (root) PASSWD: /bin/false\n"
    "[file: late]\n"
    "carol ALL = (root) LOG_INPUT: /bin/echo\n"
)


def _rules(text):
    return [entry for entry in parse_rules(text) if entry["kind"] == "rule"]


def test_included_rules_are_expanded_in_place() -> None:
    rules = _rules(INCLUDE_TEXT)
    assert [rule["source"] for rule in rules] == ["main", "late", "main"]
    assert rules[1]["commands"] == ["/bin/echo"]
    assert rules[0]["order"] < rules[1]["order"] < rules[2]["order"]


def test_command_requires_exact_arguments() -> None:
    rule = _rules("alice ALL = (root) /bin/ls")[0]
    assert match_command(rule, ["/bin/ls"], None)["matched"] is True
    assert match_command(rule, ["/bin/ls", "-la"], None)["matched"] is False
    assert match_command({"commands": ["ALL"]}, [], None)["matched"] is False


def test_password_tag_revokes_no_password() -> None:
    assert check_tags({"tags": ["NOPASSWD", "PASSWD"]})["nopasswd"] is False
    assert check_tags({"tags": ["NOEXEC", "LOG_INPUT"]}) == {
        "nopasswd": False,
        "noexec": True,
        "setenv": False,
        "log_input": True,
    }


def test_last_matching_rule_decides() -> None:
    rules = parse_rules(
        "alice ALL = (root) NOPASSWD: /bin/true\n"
        "alice ALL = (root) PASSWD: /bin/true\n"
    )
    result = evaluate("alice", "web1", ["/bin/true"], rules)
    assert result["decision"] == "allow"
    assert result["nopasswd"] is False
    assert result["order"] == 1


def test_batch_items_do_not_share_results() -> None:
    rules = parse_rules("alice ALL = (root) NOPASSWD: /bin/true")
    results = batch_eval(
        [
            {"user": "alice", "host": "web1", "argv": ["/bin/true"], "rules": rules},
            {"user": "alice", "host": "web1", "argv": ["/bin/false"], "rules": rules},
        ]
    )
    assert results[0]["decision"] == "allow"
    assert results[1]["decision"] == "deny"