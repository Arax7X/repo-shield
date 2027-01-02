# Changelog

## Unreleased

- An `args` value that is not a list no longer stops the scan.
- Redirected output on Windows no longer crashes on names with letters outside its codepage.
- Cutting the output short, as with `| head`, no longer ends in an error.
- Dependency names one typo away from popular packages are reported.
- Automatic approval of every tool server in a repository is reported.
- Usage lists the AI agent checks.
- Characters that reorder how source code is displayed are reported.
- Invisible text that an AI assistant would read is reported.
- Agent hooks that download and run a script are reported.
- Agent tool servers reached without encryption are reported.
- Agent tool servers downloaded without a fixed version are reported.
- Agent settings that skip approval or allow any command are reported.
- Usage covers --history.
- --history finds secrets that a later commit removed.
- Lock files that download over plain http are reported.
- Dependencies fetched from git or a URL without a commit hash are reported.
- Finds the private key in kubeconfig files.
- A very long line in a workflow or Dockerfile no longer stalls the scan for minutes.
- A TypeScript or Python type name after `password:` or `token:` is no longer reported as a secret.
- A placeholder default such as `${PASSWORD:-changeme}` is no longer reported.
- Finds a workflow download piped to a shell when the command goes over two lines.
- Finds secrets written with a type, such as `api_key: str = "..."`.
- Finds values set with `:=`, as in Go.
- Reads UTF-16 files, which PowerShell writes, and files that start with a byte order mark.
- Finds Mailchimp keys.
- Finds Slack app tokens.
- Finds passwords in JDBC URLs.
- Finds Azure shared access signatures.
- Finds Azure storage keys.
- Finds Stripe webhook secrets.
- Finds Microsoft Teams webhook URLs.
- Groq and Replicate API keys are found.
- Atlassian, Notion, Figma, New Relic and Square keys are found.
- Docker, RubyGems, GitLab runner, Netlify, Supabase and PlanetScale tokens are found.
- Google OAuth, Databricks, Pulumi and Doppler credentials are found.
- Postman API keys are reported.
- Linear API keys are reported.
- age secret keys are reported.
- HashiCorp Vault tokens are reported.
- Grafana service account tokens are reported.
- Quoted passwords with punctuation, such as `!` or `@`, are reported. Before, most strong passwords were missed.
- A YAML key on the line after `token:` or `password:`, such as `expirationSeconds` in a Kubernetes manifest, is no longer reported as a secret.
- GitLab, Discord, SendGrid, PyPI, Shopify, DigitalOcean, Hugging Face and Telegram tokens are reported.
- Slack webhook addresses are reported: anyone who has one can post to the channel.
- A database password is reported when the host only starts like a local one, such as `db.internal`.
- A comment with `repo-shield: allow` leaves out the secret on that line, for test values and examples.
- `--exclude docs` and `--exclude docs/` leave out the whole folder. Before, they matched nothing.
- Every secret in a file is reported, not only the first. A secret added to a file that already had one in the baseline is no longer hidden.
- A commented-out workflow line, such as `# run: curl ... | sh`, is no longer reported.
- Secrets in a `.env` file that is listed in `.gitignore` and not tracked by git are no longer reported, so the pre-commit hook does not block every commit.
- Can run as a pre-commit hook.
- `--write-baseline` and `--baseline` report only findings that are new.
- Can be used as a GitHub Action.
- Can be installed with pipx or pip, which adds a `repo-shield` command.
- `--sarif` writes a report for GitHub code scanning.
- `--github` prints GitHub Actions annotations.
- `--markdown` prints a table of findings.
- Every `.env.*` file is reported, except example and template files.
- An action pinned to `main` in quotes is now caught.
- A download verified with `ADD --checksum` is no longer reported.
- A Dockerfile that pipes a download into a shell is reported.
- Files named like `api.Dockerfile` get the Docker checks.
- Workflows: downloads run through `sudo -E bash`, `bash <(curl ...)` or `sh -c "$(curl ...)"` are found, and `curl ... || sh` is no longer called a pipe.
- Terraform references, such as a password set from `var.db_password`, are no longer reported.
- Secrets written under a quoted name, such as `"apiKey": "..."` in JSON, are found.
- `AWS_SECRET_ACCESS_KEY` and `SECRET_KEY` values are no longer missed.
- Stand-ins such as `your-api-key-here` and `changeme` are no longer reported.
- Code that reads a secret, such as `token = request.headers.get(...)`, is no longer reported as containing one.
- Python environments (`.venv`, `venv`, `.tox`) are skipped instead of reporting other people's packages.
- A deeply nested package.json no longer stops the scan.
- `--fail-on` chooses what fails the run.
- An `.env` file listed in `.gitignore` is no longer reported.
- Points out `.env` files.
- Warns about actions used at `@main` or `@master`.
- Warns about `pull_request_target` checking out pull request code.
- Finds npm tokens.
- Finds Stripe live keys.
- Finds Slack tokens.
- An executable script that starts with `#!` is no longer reported
- Files such as Dockerfile.prod and `ADD --chown=... https://` are checked
- A package.json that is a list no longer crashes the scan
- Fine-grained GitHub tokens and temporary AWS keys are found
- Encrypted, DSA and PGP private keys are found
- A download piped into sha256sum is no longer reported as running a script

## 0.1.1

- A folder that does not exist is an error instead of scoring 100
- Projects stored under a folder named `build`, `dist` or `target` are scanned
- A single file can be scanned

## 0.1.0

- Initial offline repository preflight scanner
- Secret, lifecycle-script, workflow, container, and executable checks
- Text and JSON output
