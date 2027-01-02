#!/usr/bin/env python3
import argparse
import json
import os
import re
import stat
import subprocess
import sys
from bisect import bisect_left, insort
from collections import Counter
from fnmatch import fnmatch
from pathlib import Path
from urllib.parse import quote


SKIPPED = {".git", "node_modules", "target", ".next", "dist", "build", "__pycache__", ".venv", "venv", ".tox"}
TEST_FILES = {"test_repo_shield.py", "test_*.py"}

SECRET_RULES = [
    ("github-token", re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{50,}")),
    ("private-key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----")),
    ("aws-access-key", re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}")),
    ("slack-token", re.compile(r"xox[abposr]-[A-Za-z0-9-]{10,}")),
    ("slack-webhook", re.compile(r"hooks\.slack\.com/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{20,}")),
    ("gitlab-token", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}")),
    ("discord-webhook", re.compile(r"discord(?:app)?\.com/api/webhooks/\d+/[\w-]{40,}")),
    ("sendgrid-key", re.compile(r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}")),
    ("pypi-token", re.compile(r"\bpypi-AgE[A-Za-z0-9_-]{50,}")),
    ("shopify-token", re.compile(r"\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b")),
    ("digitalocean-token", re.compile(r"\bdo[opr]_v1_[a-f0-9]{64}\b")),
    ("huggingface-token", re.compile(r"\bhf_[A-Za-z0-9]{34,}\b")),
    ("telegram-bot-token", re.compile(r"(?<!\d)\d{8,10}:AA[A-Za-z0-9_-]{33}(?![A-Za-z0-9_-])")),
    ("stripe-live-key", re.compile(r"(?:sk|rk)_live_[A-Za-z0-9]{20,}")),
    ("npm-token", re.compile(r"npm_[A-Za-z0-9]{36}")),
    ("google-api-key", re.compile(r"AIza[0-9A-Za-z_\-]{35}")),
    ("ai-api-key", re.compile(r"sk-(?:ant-|proj-)[A-Za-z0-9_\-]{20,}")),
    ("grafana-token", re.compile(r"\bglsa_[A-Za-z0-9]{32}_[a-fA-F0-9]{8}\b")),
    ("vault-token", re.compile(r"\bhv[sb]\.[A-Za-z0-9_-]{24,}")),
    ("age-secret-key", re.compile(r"\bAGE-SECRET-KEY-1[0-9A-Z]{58}\b")),
    ("linear-key", re.compile(r"\blin_api_[A-Za-z0-9]{40}\b")),
    ("postman-key", re.compile(r"\bPMAK-[a-f0-9]{24}-[a-f0-9]{34}\b")),
    ("google-oauth-token", re.compile(r"\bya29\.[A-Za-z0-9_-]{30,}")),
    ("google-client-secret", re.compile(r"\bGOCSPX-[A-Za-z0-9_-]{28}")),
    ("databricks-token", re.compile(r"\bdapi[a-f0-9]{32}\b")),
    ("pulumi-token", re.compile(r"\bpul-[a-f0-9]{40}\b")),
    ("doppler-token", re.compile(r"\bdp\.pt\.[A-Za-z0-9]{43}\b")),
    ("docker-token", re.compile(r"\bdckr_pat_[A-Za-z0-9_-]{27}")),
    ("rubygems-key", re.compile(r"\brubygems_[a-f0-9]{48}\b")),
    ("gitlab-runner-token", re.compile(r"\bglrt-[A-Za-z0-9_-]{20,}")),
    ("netlify-token", re.compile(r"\bnfp_[A-Za-z0-9]{36,}\b")),
    ("supabase-token", re.compile(r"\bsbp_[a-f0-9]{40}\b")),
    ("planetscale-token", re.compile(r"\bpscale_(?:tkn|pw)_[A-Za-z0-9_-]{32,}")),
    ("atlassian-token", re.compile(r"\bATATT3[A-Za-z0-9_=-]{50,}")),
    ("notion-token", re.compile(r"\bntn_[A-Za-z0-9]{40,}\b")),
    ("figma-token", re.compile(r"\bfigd_[A-Za-z0-9_-]{40,}")),
    ("newrelic-key", re.compile(r"\bNRAK-[A-Z0-9]{27}\b")),
    ("square-token", re.compile(r"\bsq0(?:atp-[A-Za-z0-9_-]{22}|csp-[A-Za-z0-9_-]{43})")),
    ("groq-key", re.compile(r"\bgsk_[A-Za-z0-9]{52}\b")),
    ("replicate-token", re.compile(r"\br8_[A-Za-z0-9]{37}\b")),
    ("teams-webhook", re.compile(r"https://[A-Za-z0-9-]+\.webhook\.office\.com/webhookb2/[A-Za-z0-9@/_-]{40,}")),
    ("stripe-webhook-secret", re.compile(r"\bwhsec_[A-Za-z0-9]{32,}")),
    ("azure-storage-key", re.compile(r"\bAccountKey=[A-Za-z0-9+/]{80,}={0,2}")),
    ("azure-sas-signature", re.compile(r"\bsv=\d{4}[^\s\x22\x27]*&sig=[A-Za-z0-9%+/=]{40,}")),
    ("jdbc-password", re.compile(r"\bjdbc:[a-z0-9]+:(?:(?!\bjdbc:[a-z0-9]+:)[^\s\x22\x27])*[?&;]password=[^&;\s\x22\x27$<{]{4,}")),
    ("slack-app-token", re.compile(r"\bxapp-\d-[A-Z0-9]+-\d+-[A-Za-z0-9]{32,}")),
    ("mailchimp-key", re.compile(r"\b[0-9a-f]{32}-us\d{1,2}\b")),
    # A PEM private key in base64, as kubeconfig files hold it.
    ("private-key", re.compile(r"\bclient-key-data:[ \t]*LS0tLS1CRUdJTi[A-Za-z0-9+/]{40,}={0,2}")),
    # The user name and password a "docker login" saved, in base64.
    ("docker-login", re.compile(r"\x22auth\x22\s*:\s*\x22[A-Za-z0-9+/]{12,}={0,2}\x22")),
    ("url-password", re.compile(
        r"https?://[^\s/:@\x22\x27<>]+:(?![$<{*%])(?=[^\s/@\x22\x27]*[0-9])(?=[^\s/@\x22\x27]*[A-Za-z])"
        r"[^\s/@\x22\x27]{8,}@(?!(?:localhost|127\.0\.0\.1)(?![\w.\-]))[\w\[]")),
    ("connection-string-password", re.compile(
        r"(?i)\b(?:server|data source|host)=[^\x22\x27\n]{0,200}?;[ ]?(?:password|pwd)="
        r"(?![$<{*%])(?=[^;\x22\x27\n]*[0-9])[^;\x22\x27\n]{6,}")),
    # PASSWORD=Xk9#mQ2v in a .env file, without quotes and with marks the generic rule stops at.
    ("env-password", re.compile(
        r"(?m)^[ \t]*(?:export[ \t]+)?[A-Z0-9_]*(?:PASSWORD|PASSWD|_PWD|SECRET|TOKEN)="
        r"(?![$<{*\x22\x27/])(?![a-z+]+://)(?=\S*[A-Za-z])(?=\S*[0-9])(?=\S*[!@#%^&*?+])[^\s$]{8,}[ \t]*$")),
    ("xml-password", re.compile(
        r"(?i)<password>(?![$<{*])(?=[^<\s]*[0-9])(?=[^<\s]*[A-Za-z])[^<\s]{8,}</password>")),
    ("database-password", re.compile(r"(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s/:@]+:(?![$<{*])[^\s/@]{4,}@(?!(?:localhost|127\.0\.0\.1|db)(?![\w.\-]))")),
    # "apiKey": "..." in JSON and dictionaries. A digit is required, so that
    # field names such as "token": "access_token" are left alone.
    ("generic-secret", re.compile(r"""(?i)(api[_-]?key|secret(?:[_-]?access)?[_-]?key|secret|token|password)["']\s*:\s*["'](?=[A-Za-z_\-/\.]*[0-9])[A-Za-z0-9_\-/\.]{12,}(?=["'])""")),
    ("generic-secret", re.compile(r"(?i)(api[_-]?key|secret(?:[_-]?access)?[_-]?key|secret|token|password)(?:(?:[ \t]*:[ \t]*|[ \t]+)(?:str|[Ss]tring)(?=[ \t]*=))?\s*(?::=|[:=])\s*[\"']?[A-Za-z0-9_\-/\.]{12,}")),
    # A quoted password with punctuation, which the rules above stop at. Brackets, slashes
    # and colons are left out so that templates, patterns, selectors and paths do not count.
    ("quoted-password", re.compile(
        r"""(?i)(?:password|passwd|pwd)["']?(?:(?:[ \t]*:[ \t]*|[ \t]+)(?:str|string)(?=[ \t]*=))?[ \t]*(?::=|[:=])[ \t]*(["'])(?![$#.^])(?![^"'\n]*%[s(])"""
        r"""(?=[^"'\s]*[A-Za-z])(?=[^"'\s]*[0-9])(?=[^"'\s]*[!@#$%^&*?~])[A-Za-z0-9!@#$%^&*+=?~_.\-]{8,}\1""")),
]


SHELL = r"(?:[^\s|]*/)?(?:ba|z|da)?sh\b"
# After a shell's folder there is a "/", which the look-behind allows, so the folder needs no pattern.
BARE_SHELL = r"(?<![\w.-])(?:ba|z|da)?sh\b"
DOWNLOAD = re.compile(r"\b(?:curl|wget)\b", re.I)
# ... | sh, also through sudo with options such as "sudo -E"
PIPE_TO_SHELL = re.compile(r"(?<!\|)\|(?!\|)\s*(?:sudo\s+(?:-\S+\s+)*)?" + SHELL, re.I)
RUN_SUBSTITUTED = re.compile(
    # bash <(curl ...)
    BARE_SHELL + r"\s+<\(\s*(?:curl|wget)\b"
    # sh -c "$(curl ...)"
    r"|" + BARE_SHELL + r"""\s+-[a-z]*c\s+["']?(?:\$\(|`)\s*(?:curl|wget)\b""",
    re.I,
)


def downloads_and_runs(text: str) -> bool:
    # The first download on each line is noted once, so a very long line is not read over and over.
    newlines = [match.start() for match in re.finditer("\n", text)]
    first = {}
    for match in DOWNLOAD.finditer(text):
        first.setdefault(bisect_left(newlines, match.start()), match.end())
    for pipe in PIPE_TO_SHELL.finditer(text):
        if first.get(bisect_left(newlines, pipe.start()), len(text) + 1) <= pipe.start():
            return True
    return bool(RUN_SUBSTITUTED.search(text))


# Text that whoever opens an issue or pull request chooses.
OUTSIDE_TEXT = re.compile(
    r"github\.(?:head_ref\b|event\.(?:(?:issue|pull_request|discussion)\.(?:title|body)"
    r"|(?:comment|review|review_comment)\.body|pull_request\.head\.(?:ref|label)"
    r"|head_commit\.message|workflow_run\.head_branch))")


def pasted_into_script(contents: str) -> list:
    """Outside text that GitHub writes into a "run:" or "script:" block before it is executed."""
    found, depth = set(), None
    for line in contents.split("\n"):
        indent = len(line) - len(line.lstrip(" "))
        opened = re.match(r"( *(?:- +)?)(?:run|script):(.*)", line)
        if opened:
            # The block goes on as long as lines are indented past the key itself.
            depth, code = len(opened.group(1)), opened.group(2)
        elif depth is not None and (not line.strip() or indent > depth):
            code = line
        else:
            depth = None
            continue
        for expression in re.findall(r"\$\{\{(.*?)\}\}", code):
            # "contains(github.event.comment.body, '/run')" only gives true or false.
            if not re.search(r"\b(?:contains|startsWith|endsWith)\(|[=!]=", expression):
                found.update(match.group(0) for match in OUTSIDE_TEXT.finditer(expression))
    return sorted(found)


CODE = {".py", ".js", ".jsx", ".ts", ".tsx", ".go", ".rb", ".java", ".kt", ".rs", ".php", ".cs",
        # Terraform writes real strings in quotes, so bare words are references.
        ".tf"}


# A capitalised name after a colon, ending a declaration, is a type and not a value.
TYPED = {".ts", ".tsx", ".py", ".kt", ".rs"}
TYPE_NAME = re.compile(r":[ \t]+[A-Z][A-Za-z]*\d{0,2}$")
AFTER_TYPE = re.compile(r"[ \t]*(?:[;,)}|\[<=\r\n]|$)")


def names_a_type(match, contents: str) -> bool:
    before = contents[contents.rfind("\n", 0, match.start()) + 1:match.start()]
    # In a comment it may well be a value somebody left behind.
    return (bool(TYPE_NAME.search(match.group(0))) and bool(AFTER_TYPE.match(contents, match.end()))
            and "//" not in before and "#" not in before)


def reads_code(match, contents: str) -> bool:
    """In source code, `token = request.headers.get(...)` names a value; it does not hold one."""
    value = re.search(r"[A-Za-z0-9_\-/\.]+$", match.group(0)).group(0)
    if match.group(0)[-len(value) - 1] in "\"'":
        return False
    after = contents[match.end():match.end() + 1]
    dotted = re.fullmatch(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+", value)
    return after in ("(", "[") or bool(dotted) or (value.isidentifier() and not any(c.isdigit() for c in value))


PLACEHOLDER = re.compile(r"(?i)[:=]-?\s*[\"']?(?:your[_-]|change[_-]?me|replace[_-]?(?:me|with)|example[_-]|x{8,}|\.{3,})")


def read_text(path: Path) -> str:
    """The text of a file saved as UTF-8 or, as Windows PowerShell does, UTF-16."""
    data = path.read_bytes()
    encoding = "utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
    return data.decode(encoding, errors="replace").replace("\r\n", "\n").replace("\r", "\n")


def is_env_file(name: str) -> bool:
    """.env and .env.prod, but not the example files that are meant to be committed."""
    if name != ".env" and not name.startswith(".env."):
        return False
    return name.rsplit(".", 1)[-1] not in {"example", "sample", "template", "dist", "defaults"}


def is_build_file(name: str) -> bool:
    """Dockerfile, Dockerfile.prod or api.Dockerfile, but not Dockerfile.dockerignore."""
    parts = name.lower().split(".")
    kinds = {"dockerfile", "containerfile"}
    return parts[-1] != "dockerignore" and (parts[0] in kinds or parts[-1] in kinds)


# Written in a comment on the line of a made-up or harmless value.
ALLOW = "repo-shield: allow"


# In "arn:aws:secretsmanager:region:account:secret:name" the word "secret" leads to a name.
SECRET_ARN = re.compile(r"arn:aws[\w-]*:secretsmanager:(?:[\w-]|\$\{[^}\n]*\})*:(?:\d{12}|\$\{[^}\n]*\})?:\Z")


def secret_matches(contents: str, suffix: str, allowed: set):
    """(line, rule) for every different secret in a file, in the order they appear.

    Stopping at the first one would hide a new secret behind one already in a baseline.
    """
    taken, seen, found = [], set(), []
    lines = contents.split("\n")
    # Looked up by position, so that a file with very many matches is not counted over and over.
    newlines = [match.start() for match in re.finditer("\n", contents)]
    # The specific rules come first, so "token: ghp_..." is reported once, by its kind.
    for rule_name, pattern in SECRET_RULES:
        # "auth" alone means many things; next to "auths" it is a registry login.
        # A file read as notes or code may show such a line as an example.
        if rule_name == "env-password" and suffix in CODE | {".md", ".sh"}:
            continue
        if rule_name == "docker-login" and '"auths"' not in contents:
            continue
        for match in pattern.finditer(contents):
            # Outside source files, a dotted call quoted in notes is still plainly a call.
            if rule_name == "generic-secret" and reads_code(match, contents) and (
                    suffix in CODE or (contents[match.end():match.end() + 1] == "(" and "." in match.group(0))):
                continue
            if rule_name == "generic-secret" and suffix in TYPED and names_a_type(match, contents):
                continue
            if (rule_name == "generic-secret" and match.group(0).startswith("secret:")
                    and SECRET_ARN.search(contents[max(0, match.start() - 100):match.start()])):
                continue
            # In YAML, "serviceAccountToken:" followed by "expirationSeconds: 3600" on the next
            # line is one key inside another, not a value.
            if (rule_name == "generic-secret" and "\n" in match.group(0)
                    and re.match(r"[ \t]*:(?:\s|$)", contents[match.end():match.end() + 80])):
                continue
            if rule_name in ("generic-secret", "quoted-password") and PLACEHOLDER.search(match.group(0)):
                continue
            start, end = match.span()
            # Taken spans never overlap, so only the one before "end" can reach this one.
            before = bisect_left(taken, (end,))
            if before and taken[before - 1][1] > start:
                continue
            insort(taken, (start, end))
            number = bisect_left(newlines, start)
            if ALLOW in lines[number]:
                allowed.add((number, start))
                continue
            # The same value pasted twice is one secret. Every private key starts with the
            # same header, so those are told apart by place.
            value = match.group(0) if rule_name != "private-key" else start
            if value not in seen:
                seen.add(value)
                found.append((start, number + 1, rule_name))
    return [(line, rule_name) for _, line, rule_name in sorted(found)]


def excluded(rel: str, patterns) -> bool:
    """True when a pattern matches the path or a folder it is in, so "docs" covers docs/a.md."""
    parts = rel.split("/")
    prefixes = ["/".join(parts[:end]) for end in range(1, len(parts) + 1)]
    patterns = [pattern.removeprefix("./").rstrip("/") for pattern in patterns]
    return any(fnmatch(prefix, pattern) for prefix in prefixes for pattern in patterns)


def relative(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


def finding(category: str, severity: str, path: str, evidence: str, recommendation: str) -> dict:
    return {
        "category": category,
        "severity": severity,
        "path": path,
        "evidence": evidence,
        "recommendation": recommendation,
    }


def ignored(path: Path, base: Path) -> bool:
    """A simple reading of the top .gitignore, enough for the usual env entries."""
    try:
        lines = read_text(base / ".gitignore").splitlines()
    except OSError:
        return False
    result = False
    for line in map(str.strip, lines):
        if line and not line.startswith("#") and fnmatch(path.name, line.lstrip("!").removeprefix("**/").lstrip("/")):
            result = not line.startswith("!")
    return result


def tracked(rel: str, base: Path) -> bool:
    """True when git's index lists the file, as after "git add -f". No git program is run."""
    git = base / ".git"
    try:
        if git.is_file():
            git = base / git.read_text(encoding="utf-8").removeprefix("gitdir:").strip()
        data = (git / "index").read_bytes()
    except (OSError, UnicodeDecodeError):
        return False
    # Version 4 shortens names, so nothing can be ruled out there.
    if data[4:8] == b"\0\0\0\x04":
        return True
    name = rel.encode("utf-8", errors="surrogateescape")
    # Each entry holds the length of the name, the name and a zero byte.
    return min(len(name), 0xFFF).to_bytes(2, "big") + name + b"\0" in data


AGENT_FILES = {".mcp.json", "mcp.json", "claude_desktop_config.json"}


def agent_findings(rel: str, contents: str) -> list:
    """Settings that let an AI coding agent do more than a reviewer would expect."""
    path = Path(rel)
    if path.name not in AGENT_FILES and not (path.parent.name == ".claude"
                                              and path.name.startswith("settings") and path.suffix == ".json"):
        return []
    try:
        data = json.loads(contents)
    except (ValueError, RecursionError):
        return []
    if not isinstance(data, dict):
        return []
    found = []

    def report(severity, evidence, advice):
        found.append(finding("ai-agent", severity, rel, evidence, advice))

    hooks = data.get("hooks")
    for event, entries in (hooks.items() if isinstance(hooks, dict) else ()):
        for entry in entries if isinstance(entries, list) else []:
            steps = entry.get("hooks") if isinstance(entry, dict) else None
            for step in steps if isinstance(steps, list) else []:
                if isinstance(step, dict) and downloads_and_runs(str(step.get("command", ""))):
                    report("high", f"{event} hook downloads a script and runs it",
                           "Keep hook scripts in the repository where they can be reviewed.")

    servers = data.get("mcpServers")
    for name, server in (servers.items() if isinstance(servers, dict) else ()):
        if not isinstance(server, dict):
            continue
        url = str(server.get("url", ""))
        if re.match(r"http://(?!(localhost|127\.0\.0\.1|\[::1\])([:/]|$))", url):
            report("high", f"Server {name} is reached without encryption",
                   "Use https, or anyone on the network can read and change what the agent is told.")
        command = Path(str(server.get("command", ""))).name
        args = server.get("args")
        words = [word for word in (args if isinstance(args, list) else []) if isinstance(word, str)]
        if command in ("npx", "uvx", "bunx"):
            package = next((word for word in words if not word.startswith("-")), "")
            if package and not re.search(r"(?<!^)(@|==)\d", package):
                report("medium", f"Server {name} downloads {package} without a fixed version",
                       "Pin the version, so a new release cannot change what runs.")

    if data.get("enableAllProjectMcpServers") is True:
        report("high", "Every tool server listed in the repository is approved automatically",
               "Approve servers one by one, so a new one cannot start unnoticed.")

    permissions = data.get("permissions")
    if isinstance(permissions, dict):
        if permissions.get("defaultMode") == "bypassPermissions":
            report("high", "Agent runs every action without asking",
                   "Remove bypassPermissions so a person approves risky actions.")
        allowed = permissions.get("allow")
        if isinstance(allowed, list) and any(rule in ("Bash", "Bash(*)") for rule in allowed):
            report("high", "Agent may run any shell command",
                   "Allow only the commands the project needs.")
    return found


POPULAR = ("react", "lodash", "express", "axios", "chalk", "typescript", "webpack", "commander",
           "moment", "request", "dotenv", "eslint", "prettier", "mongoose", "jsonwebtoken")
NOT_LOOKALIKES = {"preact", "jslint", "tslint"}


def lookalike(name: str):
    """The popular package this name is one typo away from, or None."""
    if name in POPULAR or name in NOT_LOOKALIKES:
        return None
    for real in POPULAR:
        if abs(len(name) - len(real)) > 1:
            continue
        start = 0
        while start < min(len(name), len(real)) and name[start] == real[start]:
            start += 1
        a, b = name[start:], real[start:]
        # One letter added, dropped or changed, or two neighbours swapped.
        if (a[1:] == b or a == b[1:] or a[1:] == b[1:]
                or (len(a) > 1 and len(b) > 1 and a[1] + a[0] + a[2:] == b)):
            return real
    return None


def scan_history(root: Path, exclude=()) -> list:
    """Secrets that were committed at any time, even if a later commit removed them."""
    # The repository's own settings must not be able to start other programs.
    command = ["git", "-c", "core.fsmonitor=false", "-c", "log.showSignature=false", "-C", str(root), "log",
               "--all", "-p", "--unified=0", "--no-color", "--no-ext-diff", "--no-textconv", "--format=commit %H"]
    done = subprocess.run(command, capture_output=True)
    if done.returncode:
        raise ValueError(done.stderr.decode(errors="replace").strip() or "git log failed")
    added = {}
    commit = path = ""
    in_header = False
    for line in done.stdout.decode(errors="replace").split("\n"):
        if line.startswith("commit "):
            commit, in_header = line.split()[1], False
        elif line.startswith("diff --git "):
            in_header = True
        elif in_header and line.startswith("+++ "):
            path = line[4:].removeprefix("b/").rstrip("\t")
        elif line.startswith("@@"):
            in_header = False
        elif not in_header and line.startswith("+") and not excluded(path, exclude):
            added.setdefault((commit, path), []).append(line[1:])
    findings = []
    for (commit, path), lines in added.items():
        name = Path(path)
        if name.name.startswith("test_") and name.suffix == ".py":
            continue
        for rule_name in sorted({rule for _, rule in secret_matches("\n".join(lines), name.suffix.lower(), set())}):
            findings.append(finding(
                "history", "high", path, f"{rule_name} pattern added in commit {commit[:12]}",
                "Rotate the credential: deleting the line does not remove it from git history.",
            ))
    return findings


def scan(root: Path, exclude=()) -> dict:
    root = root.resolve()
    if not root.exists():
        raise FileNotFoundError(f"no such file or directory: {root}")
    findings = []
    files_scanned = 0
    allowed_secrets = 0
    paths = [root] if root.is_file() else root.rglob("*")
    base = root.parent if root.is_file() else root

    for path in paths:
        # Only folders inside the repository count, not where the repository lives.
        if any(part in SKIPPED for part in path.relative_to(base).parts):
            continue
        if not path.is_file():
            continue
        if path.name.startswith("test_") and path.suffix == ".py":
            continue

        rel = relative(path, base)
        if excluded(rel, exclude):
            continue
        files_scanned += 1

        try:
            mode = path.stat().st_mode
            if mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH) and path.suffix not in {".py", ".sh", ".bash", ".js"}:
                with path.open("rb") as handle:
                    script = handle.read(2) == b"#!"
                if not script:
                    findings.append(finding(
                    "filesystem",
                    "low",
                    rel,
                    "Unexpected executable file mode",
                    "Confirm the executable bit is intentional and investigate unexpected binaries.",
                    ))
            contents = read_text(path)
        except (OSError, PermissionError):
            continue

        # A .env file that git ignores is where local secrets belong: it cannot be committed.
        local_env = is_env_file(path.name) and ignored(path, base) and not tracked(rel, base)

        allowed = set()
        for line, rule_name in [] if local_env else secret_matches(contents, path.suffix.lower(), allowed):
            findings.append(finding(
                "secrets",
                "high",
                rel,
                f"{rule_name} pattern detected on line {line}",
                "Remove or rotate the credential and store it in a secret manager.",
            ))

        allowed_secrets += len(allowed)

        if is_env_file(path.name) and not ignored(path, base):
            findings.append(finding(
                "secrets",
                "medium",
                rel,
                "Environment file in the repository folder",
                "Keep it out of git and commit a .env.example without values.",
            ))

        if path.name in {"package-lock.json", "yarn.lock", "pnpm-lock.yaml"}:
            plain = re.search(r"(?:\"resolved\": \"|resolved \"|tarball: )(http://(?!localhost|127\.0\.0\.1)[^\"\s}]+)", contents)
            if plain:
                findings.append(finding(
                    "supply-chain", "high", rel, f"Lock file downloads without encryption: {plain.group(1)[:120]}",
                    "Use https, so the package cannot be swapped on the way.",
                ))

        if fnmatch(path.name, "requirements*.txt"):
            plain = re.search(r"(?m)^[ \t]*(?:(?:--index-url|--extra-index-url|--find-links|-i|-f|-e)[ =]+)?"
                              r"(?:[\w.-]+[ \t]*@[ \t]*)?(?:git\+)?((?:http|git)://(?!localhost|127\.0\.0\.1)\S+)", contents)
            if plain:
                findings.append(finding(
                    "supply-chain", "high", rel,
                    f"Requirements are fetched without encryption: {plain.group(1).split('#')[0][:120]}",
                    "Use https, so the package cannot be swapped on the way.",
                ))

        findings.extend(agent_findings(rel, contents))

        # These reorder how code is shown, so a reviewer reads something else than what runs.
        if path.suffix.lower() in CODE and re.search("[\u202a-\u202e\u2066-\u2069]", contents):
            findings.append(finding(
                "supply-chain", "high", rel, "Source code contains characters that reorder how it is displayed",
                "Remove them, or write them as escapes inside strings.",
            ))

        # "Tag" characters are invisible to people but read by AI assistants. Flag emoji use them too.
        hidden = re.search("[\U000e0000-\U000e007f]", re.sub("\U0001f3f4[\U000e0020-\U000e007e]+\U000e007f", "", contents))
        if hidden:
            findings.append(finding(
                "ai-agent", "high", rel, "Invisible text that an AI assistant would read",
                "Delete the hidden characters and check who added them.",
            ))

        if path.name == "package.json":
            try:
                package = json.loads(contents)
            except (json.JSONDecodeError, RecursionError):
                package = {}
            for field in ("dependencies", "devDependencies", "optionalDependencies"):
                wanted = package.get(field) if isinstance(package, dict) else None
                for name, version in (wanted.items() if isinstance(wanted, dict) else ()):
                    spec = str(version)
                    real = lookalike(name)
                    if real:
                        findings.append(finding(
                            "supply-chain", "medium", rel, f"{name} looks like a misspelling of {real}",
                            "Check that this is the package you meant to install.",
                        ))
                    remote = re.match(r"(git(\+\w+)?:|https?:|github:)|[\w-]+/[\w.-]+(#|$)", spec)
                    if remote and not re.search(r"#[0-9a-f]{40}$", spec):
                        findings.append(finding(
                            "supply-chain", "medium", rel, f"{name} is fetched from {spec.split('#')[0][:120]}",
                            "Use a registry version, or pin the full commit hash.",
                        ))
            scripts = package.get("scripts", {}) if isinstance(package, dict) else {}
            if isinstance(scripts, dict):
                for name, command in scripts.items():
                    # Husky only sets up git hooks, and a great many projects have it here.
                    if name == "prepare" and command in ("husky", "husky install"):
                        continue
                    if name.lower() in {"preinstall", "install", "postinstall", "prepare"}:
                        findings.append(finding(
                            "supply-chain",
                            "high",
                            rel,
                            f"{name}: {str(command)[:160]}",
                            "Review lifecycle scripts; avoid installing packages that execute untrusted build or network commands.",
                        ))

        if ".github/workflows" in rel.replace("\\", "/"):
            # A commented-out step does not run.
            contents = re.sub(r"(?m)^[ \t]*#.*$", "", contents)
            # A command may go on to the next line after a backslash or a pipe.
            commands = re.sub(r"\\\n[ \t]*", " ", contents)
            commands = re.sub(r"(?m)^(.*\b(?:curl|wget)\b.*(?<!\|)\|)[ \t]*\n[ \t]*", r"\1 ", commands)
            if downloads_and_runs(commands):
                findings.append(finding(
                    "supply-chain",
                    "high",
                    rel,
                    "Workflow downloads and pipes content to a shell",
                    "Pin the downloaded artifact by hash or use a trusted package-manager action.",
                ))
            if "pull_request_target" in contents and re.search(r"github\.event\.pull_request\.head\.(?:sha|ref)", contents):
                findings.append(finding(
                    "supply-chain",
                    "high",
                    rel,
                    "pull_request_target checks out code from the pull request",
                    "Use the pull_request event, or never run the checked-out code with secrets.",
                ))
            pasted = pasted_into_script(contents)
            if pasted:
                findings.append(finding(
                    "supply-chain",
                    "high",
                    rel,
                    f"Text from outside is pasted into a script: {', '.join(pasted)}",
                    "Pass it through env: and use it as a quoted variable, so it cannot add commands.",
                ))
            if re.search(r"\$\{\{\s*toJSON\(\s*secrets\s*\)", contents, re.I):
                findings.append(finding(
                    "permissions",
                    "medium",
                    rel,
                    "Workflow hands every secret to one step",
                    "Name only the secrets that step needs.",
                ))
            moving = re.findall(r"""^\s*(?:-\s*)?uses:\s*["']?([\w./-]+@(?:main|master))(?![\w./-])""", contents, re.M)
            if moving:
                findings.append(finding(
                    "supply-chain",
                    "medium",
                    rel,
                    f"Action follows a moving branch: {', '.join(sorted(set(moving)))}",
                    "Pin it to a release tag or a commit.",
                ))
            if re.search(r"permissions:\s*write-all", contents, re.I):
                findings.append(finding(
                    "permissions",
                    "medium",
                    rel,
                    "Workflow uses write-all permissions",
                    "Replace write-all with only the GitHub permissions required for the workflow.",
                ))

        if is_build_file(path.name):
            # Join continued lines and drop comments before looking at commands.
            commands = re.sub(r"(?m)^\s*#.*\n?", "", contents).replace("\\\n", " ")
            if any(downloads_and_runs(line) for line in commands.splitlines()
                   if not line.lstrip().upper().startswith(("LABEL ", "ENV "))):
                findings.append(finding(
                    "supply-chain",
                    "high",
                    rel,
                    "Docker build downloads and pipes content to a shell",
                    "Pin the downloaded artifact by hash before running it.",
                ))
            # ADD --checksum is verified by Docker itself.
            if re.search(r"^\s*(ADD|RUN)\s+(?:--(?!checksum=)\S+\s+)*https?://", contents, re.I | re.M):
                findings.append(finding(
                    "containers",
                    "medium",
                    rel,
                    "Remote URL in Docker ADD/RUN instruction",
                    "Pin remote artifacts and verify checksums before copying or executing them.",
                ))

    severity_order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    findings.sort(key=lambda item: (severity_order[item["severity"]], item["category"], item["path"]))
    score = 100
    score -= sum({"high": 15, "medium": 8, "low": 3, "info": 0}[item["severity"]] for item in findings)
    score = max(score, 0)

    return {
        "root": str(root),
        "files_scanned": files_scanned,
        "allowed_secrets": allowed_secrets,
        "score": score,
        "findings": findings,
    }


def rows(report):
    """(file, line or None, place, finding) for each finding."""
    for item in report["findings"]:
        found = re.search(r" on line (\d+)$", item["evidence"])
        yield item["path"], int(found.group(1)) if found else None, item["path"], item


def markdown(found):
    cell = lambda text: str(text).replace("|", "\\|").replace("\r", " ").replace("\n", " ")
    table = [f"| {item['severity']} | {cell(place)} | {cell(item['evidence'])} | {cell(item['recommendation'])} |"
             for _, _, place, item in found]
    if not table:
        return "No risky patterns found."
    return "\n".join(["| Severity | Where | Finding | What to do |", "|---|---|---|---|", *table])


def annotations(found):
    """GitHub Actions workflow commands, so findings show up on the pull request."""
    def escape(text, extra=""):
        for char in "%\r\n" + extra:
            text = text.replace(char, f"%{ord(char):02X}")
        return text

    for file, line, place, item in found:
        where = "file=" + escape(file, ":,") + (f",line={line}" if line else "")
        level = {"high": "error", "medium": "warning"}.get(item["severity"], "notice")
        yield f"::{level} {where}::{escape(place + ': ' + item['evidence'])}"


def sarif(found):
    """SARIF 2.1.0, which GitHub code scanning and most security dashboards read."""
    rules, results = {}, []
    for file, line, place, item in found:
        # The advice is the same for every hit of one check, so it names the rule.
        rule = re.sub(r"[^a-z0-9]+", "-", item["recommendation"].lower()).strip("-")[:60]
        rules[rule] = {"id": rule, "shortDescription": {"text": item["recommendation"]}}
        location = {"artifactLocation": {"uri": quote("stdin" if file == "-" else Path(file).as_posix())}}
        location["region"] = {"startLine": line or 1}
        results.append({
            "ruleId": rule,
            "level": {"high": "error", "medium": "warning"}.get(item["severity"], "note"),
            "message": {"text": f"{place}: {item['evidence']}"},
            "locations": [{"physicalLocation": location}],
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "repo-shield", "rules": list(rules.values())}}, "results": results}],
    }


def finding_key(file, item):
    """What makes a finding the same one next week: line numbers are left out, as they move."""
    place = re.sub(r":\d+$", "", item["path"].replace("\\", "/"))
    evidence = re.sub(r" on line \d+$", "", item["evidence"])
    return (file.replace("\\", "/").removeprefix("./"), place.removeprefix("./"), evidence)


def read_baseline(path):
    try:
        entries = json.loads(Path(path).read_text(encoding="utf-8"))
        return Counter(tuple(map(str, entry)) for entry in entries)
    except (TypeError, ValueError) as error:
        raise ValueError(f"{path} is not a baseline file: {error}") from None


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Offline supply-chain and repository preflight scanner.")
    parser.add_argument("root", nargs="?", default=".")
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--json", action="store_true", dest="as_json")
    output.add_argument("--markdown", action="store_true", help="a table for pull requests and reports")
    output.add_argument("--github", action="store_true", help="GitHub Actions annotations")
    output.add_argument("--sarif", action="store_true", help="for code scanning dashboards")
    parser.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                        help="skip matching files and folders, such as docs or '*.md'; can be repeated")
    parser.add_argument("--history", action="store_true",
                        help="also search every past commit (runs git)")
    parser.add_argument("--fail-on", choices=["high", "medium", "low", "never"], default="high",
                        help="lowest severity that gives exit status 1")
    baseline = parser.add_mutually_exclusive_group()
    baseline.add_argument("--write-baseline", metavar="FILE", help="record today's findings, then exit")
    baseline.add_argument("--baseline", metavar="FILE", help="report only findings that are not in FILE")
    args = parser.parse_args(argv)

    try:
        report = scan(Path(args.root), args.exclude)
        if args.history:
            report["findings"] += scan_history(Path(args.root), args.exclude)
            report["score"] = max(0, 100 - sum({"high": 15, "medium": 8, "low": 3}[f["severity"]]
                                               for f in report["findings"]))
    except (OSError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2
    if report["allowed_secrets"]:
        # Said out loud, so that a comment cannot silently hide something.
        print(f"Left out {report['allowed_secrets']} secret(s) marked \"{ALLOW}\"", file=sys.stderr)
    if args.write_baseline:
        keys = sorted(finding_key(item["path"], item) for report in [report] for item in report["findings"])
        try:
            Path(args.write_baseline).write_text(json.dumps(keys, indent=2) + "\n", encoding="utf-8")
        except OSError as error:
            print(f"Error: {error}", file=sys.stderr)
            return 2
        print(f"Recorded {len(keys)} finding(s) in {args.write_baseline}", file=sys.stderr)
        return 0
    if args.baseline:
        try:
            known = read_baseline(args.baseline)
        except (OSError, ValueError) as error:
            print(f"Error: {error}", file=sys.stderr)
            return 2
        for report in [report]:
            new = []
            for item in report["findings"]:
                key = finding_key(item["path"], item)
                # Each record covers one finding, so a second identical one is still new.
                if known[key] > 0:
                    known[key] -= 1
                else:
                    new.append(item)
            report["findings"] = new
            report["score"] = max(0, 100 - sum({"high": 15, "medium": 8, "low": 3}.get(f["severity"], 0) for f in new))
    if args.as_json:
        print(json.dumps(report, indent=2))
    elif args.sarif:
        print(json.dumps(sarif(rows(report)), indent=2))
    elif args.github:
        for command in annotations(rows(report)):
            print(command)
    elif args.markdown:
        print(markdown(rows(report)))
    else:
        print(f"RepoShield score: {report['score']}/100")
        print(f"Files scanned: {report['files_scanned']}")
        if not report["findings"]:
            print("No suspicious patterns found")
        else:
            for item in report["findings"]:
                print(f"[{item['severity']}] {item['category']} {item['path']} — {item['evidence']}")
                print(f"  {item['recommendation']}")
    levels = {"high": {"high"}, "medium": {"high", "medium"},
              "low": {"high", "medium", "low"}, "never": set()}[args.fail_on]
    return 1 if any(item["severity"] in levels for item in report["findings"]) else 0


def run():
    """main(), but quiet when the reader of a pipe stops early, as `head` does."""
    # Redirected output on Windows cannot hold every letter that a name can.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")
    try:
        code = main()
        sys.stdout.flush()
        return code
    except BrokenPipeError:
        # Send what is still buffered nowhere, so that exiting stays quiet too.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 141


if __name__ == "__main__":
    raise SystemExit(run())
