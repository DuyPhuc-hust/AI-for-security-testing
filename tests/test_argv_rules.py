"""secai/argv_rules.py: ported from ARTEX's intercept/argv.go (AGPL-3.0) - the test cases below are translated
directly from ARTEX's own intercept/argv_test.go corpus, so this is testing against the SPEC that file
defines, not just this reimplementation's own idea of correct behaviour."""

import pytest

from secai.argv_rules import ArgvError, argv_prefix, argv_rule_matches, parse_argv_pattern

# --------------------------------------------------------------------------
# Arity table (TestArgvArityTable's cases, via the full pipeline since this module has no
# separate "ArgvPrefixOf on raw tokens" entry point - only argv_prefix(command: str))
# --------------------------------------------------------------------------

@pytest.mark.parametrize("cmd,want", [
    ("git push origin main", ["git", "push"]),
    ("git config user.name x", ["git", "config", "user.name"]),
    ("npm install left-pad", ["npm", "install"]),
    ("npm run build --watch", ["npm", "run", "build"]),
    ("docker compose up -d", ["docker", "compose", "up"]),
    ("docker ps", ["docker", "ps"]),
    ("kubectl rollout status x", ["kubectl", "rollout", "status"]),
    ("gh pr list --json", ["gh", "pr", "list"]),
    ("nmap -p 80 x", ["nmap"]),                 # fallback to tokens[0]
    ("unknowntool a b", ["unknowntool"]),       # fallback to tokens[0]
    ("cat /etc/hosts", ["cat"]),
    ("git", ["git"]),                           # arity longer than the argv
])
def test_argv_arity_table(cmd, want):
    assert argv_prefix(cmd) == want


# --------------------------------------------------------------------------
# TestArgvPrefixParsing: accepted
# --------------------------------------------------------------------------

@pytest.mark.parametrize("cmd,want", [
    ("nmap -p 80 10.0.0.1", ["nmap"]),
    ("git push --force origin main", ["git", "push"]),
    ("  git   push  ", ["git", "push"]),
    ("'git' \"push\" origin", ["git", "push"]),              # quoting is removed
    ("git 'pu'\"sh\"", ["git", "push"]),
    ("nmap \"a b\" 'c;d'", ["nmap"]),                         # metacharacters quoted in arguments
    ("nmap *.txt ~/scan", ["nmap"]),                          # glob and tilde after the prefix
    ("ls -la # $(id) in a comment", ["ls"]),                  # a comment runs nothing
    ("npm run build", ["npm", "run", "build"]),
])
def test_argv_prefix_parsing_accepted(cmd, want):
    assert argv_prefix(cmd) == want


# --------------------------------------------------------------------------
# TestArgvPrefixParsing: refused
# --------------------------------------------------------------------------

@pytest.mark.parametrize("cmd", [
    "",
    "nmap x; rm -rf /",            # list
    "nmap x && id",                 # and
    "nmap x || id",                 # or
    "nmap x | tee out",             # pipeline
    "(nmap x)",                     # subshell
    "{ nmap x; }",                  # block
    "! nmap x",                     # negation
    "nmap $(id)",                   # command substitution in an argument
    "nmap `id`",                    # backquote substitution
    'nmap "$(id)"',                 # substitution inside double quotes
    "nmap x$(id)y",                 # substitution inside a word
    "nmap <(id)",                   # process substitution
    "nmap $HOME",                   # parameter expansion
    'nmap "${x}"',                  # parameter expansion in quotes
    "nmap $((1+2))",                # arithmetic expansion
    "nmap @(a|b)",                  # extended glob
    "$X push",                      # expanded program
    "git $SUB",                     # expanded subcommand
    "git *",                        # glob in the prefix
    "git ~",                        # tilde in the prefix
    "g\\it push",                   # escape in the prefix
    "git -C /repo push",            # flag before the subcommand
    "git --no-pager log",           # flag before the subcommand
    "if true; then nmap x; fi",     # compound
    "for i in 1; do nmap; done",    # loop
    "nmap x\nid",                   # two statements
    "time nmap x",                  # time clause
    "export X=1",                   # declaration
    "'' push",                      # empty program
    "nmap 'unterminated",           # parse error
])
def test_argv_prefix_parsing_refused(cmd):
    with pytest.raises(ArgvError):
        argv_prefix(cmd)


# --------------------------------------------------------------------------
# Background / redirections / prefix assignments / wrappers
# --------------------------------------------------------------------------

@pytest.mark.parametrize("cmd", ["nmap x &", "nmap -p 80 x&"])
def test_argv_rejects_background(cmd):
    with pytest.raises(ArgvError):
        argv_prefix(cmd)


@pytest.mark.parametrize("cmd", ["nmap x > out", "nmap x >> out", "nmap x 2>&1", "nmap x < in",
                                 "nmap x &> out", "> out nmap x"])
def test_argv_rejects_redirections(cmd):
    with pytest.raises(ArgvError):
        argv_prefix(cmd)


@pytest.mark.parametrize("cmd", ["FOO=bar nmap x", "LD_PRELOAD=/tmp/x.so nmap", "A=1 B=2 nmap x", "PATH=. nmap"])
def test_argv_rejects_prefix_assignments(cmd):
    with pytest.raises(ArgvError):
        argv_prefix(cmd)


@pytest.mark.parametrize("cmd", ["command nmap x", "command -p rm -rf /", "builtin echo x", "env nmap x",
                                 "env FOO=1 nmap", "/usr/bin/env nmap", "exec nmap x", "eval nmap x",
                                 '"command" rm x'])
def test_argv_rejects_wrappers(cmd):
    with pytest.raises(ArgvError):
        argv_prefix(cmd)


def test_argv_parse_failure_is_no_match_not_an_error():
    """A command that does not parse is simply "no match" for rule matching - never an exception that would
    block the whole flow (ARTEX: "Match reports no rule and the normal flow continues")."""
    for cmd in ["nmap 'unterminated", "nmap $(", "", "nmap x; rm -rf /"]:
        assert argv_rule_matches(["nmap"], cmd) is False


# --------------------------------------------------------------------------
# Rule matching (TestArgvRuleMatching's cases)
# --------------------------------------------------------------------------

@pytest.mark.parametrize("pattern,cmd,want", [
    (["nmap"], "nmap -p 80 x", True),
    (["nmap"], "nmapx -p 80 x", False),          # not the same program
    (["nmap"], "nmap x; rm -rf /", False),
    (["nmap"], "nmap $(rm -rf /)", False),
    (["git", "push"], "git push origin main", True),
    (["git", "push"], "git push --force", True),         # flags after the prefix are not constrained
    (["git", "push"], "git pull", False),
    (["git", "push"], "git -C /repo push", False),        # a flag before the subcommand yields no prefix at all
])
def test_argv_rule_matching(pattern, cmd, want):
    assert argv_rule_matches(pattern, cmd) is want


# --------------------------------------------------------------------------
# Pattern validation (ParseArgvPattern's own rules)
# --------------------------------------------------------------------------

def test_parse_argv_pattern_accepts_a_plain_json_array():
    assert parse_argv_pattern('["git","push"]') == ["git", "push"]
    assert parse_argv_pattern('["nmap"]') == ["nmap"]


@pytest.mark.parametrize("pattern", [
    "not json",
    "{}",                       # not an array
    "[]",                       # fewer than 1 token
    "[" + ",".join(['"x"'] * 9) + "]",   # 9 tokens, over the 8-token cap
    '[""]',                     # empty token
    '["-C"]',                   # a flag
    '["git push"]',             # whitespace inside a token
    '["git;push"]',             # metacharacter inside a token
    '[1, 2]',                   # not strings
])
def test_parse_argv_pattern_rejects(pattern):
    with pytest.raises(ValueError):
        parse_argv_pattern(pattern)
