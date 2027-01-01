# RepoShield

RepoShield is a defensive, offline supply-chain preflight scanner for source repositories.

## Checks

- Secret-like tokens and private-key headers
- AI agent settings that skip approval or allow any shell command
- Agent tool servers without a fixed version or reached over plain http, and hooks that run downloads
- Invisible or display-reordering characters that hide instructions from reviewers
- npm lifecycle scripts
- Dependencies fetched from git or a URL, and lock files that download over plain http
- Workflows that download and pipe content into shells
- GitHub Actions `write-all` permissions
- Remote Docker `ADD`/`RUN` instructions
- Docker builds that pipe a download into a shell
- Unexpected executable files outside common script extensions

## Usage

```bash
python3 repo_shield.py .
python3 repo_shield.py ./project --json
python3 repo_shield.py . --history
```

`--history` also searches every past commit. It runs `git log`, so git must be installed.

Try it against the bundled suspicious package fixture:

```bash
python3 repo_shield.py examples
```

The tool is local and read-only. It does not execute repository scripts or download dependencies.

## Development

```bash
python3 -m unittest test_repo_shield.py
python3 -m py_compile repo_shield.py
```

## Newer checks

Also finds Slack, Stripe live and npm tokens, `pull_request_target` checking out pull request code, and actions used at `@main` or `@master`.

## Excluding paths

```sh
repo-shield . --exclude docs --exclude '*.snap'
```

A folder name leaves out everything in it. Repeat the option for more than one.

Secret findings name the line. Google, AI service and database credentials are recognised.

## Allow one line

Test data and examples can look like real secrets. Put `repo-shield: allow` in a comment on that line:

```python
FAKE_TOKEN = "..."  # repo-shield: allow
```

Only that line is left out, and the run says how many secrets were left out this way. When checking code you do not trust, read that number.

## Strictness

`--fail-on medium` also fails on medium findings. `--fail-on never` only reports.

## Markdown report

`--markdown` prints the findings as a table, ready for a pull request comment or a ticket.

## GitHub annotations

In a GitHub Actions step, `--github` marks each finding on the run and the pull request.

## GitHub code scanning

`--sarif` writes SARIF 2.1.0:

```yaml
- run: python3 repo_shield.py --sarif --fail-on never . > repo-shield.sarif
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: repo-shield.sarif
```

## Install as a command

```sh
pipx install git+https://github.com/Arax7X/repo-shield
repo-shield --help
```

`pip install` works too, inside a virtual environment.

## As a GitHub Action

```yaml
- uses: actions/checkout@v4
- uses: Arax7X/repo-shield@main
  with:
    path: .
    fail-on: high
```

Findings show up on the pull request. For a fixed version, use a commit SHA instead of `main`.

## Only fail on new findings

An existing project often has many findings on day one. Record them once, commit the file, and later runs report only what is new:

```sh
python3 repo_shield.py --write-baseline baseline.json .
python3 repo_shield.py --baseline baseline.json .
```

Run both from the same folder, so the file names match.

## As a pre-commit hook

Add this to `.pre-commit-config.yaml`, then run `pre-commit autoupdate --bleeding-edge` to pin the newest commit (the older version tags have no hook):

```yaml
repos:
  - repo: https://github.com/Arax7X/repo-shield
    rev: main
    hooks:
      - id: repo-shield
```

It checks the whole repository on every commit.
