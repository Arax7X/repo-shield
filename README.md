# RepoShield

![Python CI](https://github.com/Arax7X/repo-shield/actions/workflows/check.yml/badge.svg)
![Release](https://img.shields.io/github/v/release/Arax7X/repo-shield)

RepoShield is a defensive, offline supply-chain preflight scanner for source repositories.

## Checks

- Secret-like tokens and private-key headers
- npm lifecycle scripts
- Workflows that download and pipe content into shells
- GitHub Actions `write-all` permissions
- Remote Docker `ADD`/`RUN` instructions
- Unexpected executable files outside common script extensions

## Usage

```bash
python3 repo_shield.py .
python3 repo_shield.py ./project --json
```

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
