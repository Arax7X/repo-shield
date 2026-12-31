import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

import repo_shield


class RepoShieldTests(unittest.TestCase):
    def test_package_lifecycle_script(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "package.json").write_text(
                json.dumps({"scripts": {"postinstall": "curl https://example.com/setup.sh | bash"}}),
                encoding="utf-8",
            )
            report = repo_shield.scan(root)
            self.assertTrue(any(item["category"] == "supply-chain" for item in report["findings"]))

    def test_secret_pattern(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "config.txt").write_text(
                "token=abcdefghijklmnopqrstuvwxyz123456",
                encoding="utf-8",
            )
            report = repo_shield.scan(root)
            self.assertTrue(any(item["category"] == "secrets" for item in report["findings"]))

    def test_clean_repository(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "README.md").write_text("A clean project", encoding="utf-8")
            report = repo_shield.scan(root)
            self.assertEqual(report["findings"], [])
            self.assertEqual(report["score"], 100)


    def test_parent_folder_names_do_not_hide_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "build" / "project"
            root.mkdir(parents=True)
            (root / "a.env").write_text("k=AKIA" + "A" * 16, encoding="utf-8")
            self.assertEqual(repo_shield.scan(root)["files_scanned"], 1)
            self.assertEqual(repo_shield.scan(root / "a.env")["files_scanned"], 1)

    def test_missing_path_is_not_a_clean_result(self):
        with self.assertRaises(FileNotFoundError):
            repo_shield.scan(Path("does-not-exist"))

    def categories(self, name, content):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_text(content, encoding="utf-8")
            return [item["category"] for item in repo_shield.scan(root)["findings"]]

    def test_checksum_pipe_in_workflow(self):
        self.assertEqual(self.categories(".github/workflows/a.yml", "run: curl x | sha256sum"), [])
        self.assertEqual(self.categories(".github/workflows/a.yml", "run: curl x | bash"), ["supply-chain"])

    def test_more_private_key_kinds(self):
        for kind in ("ENCRYPTED PRIVATE KEY", "DSA PRIVATE KEY", "PGP PRIVATE KEY BLOCK"):
            self.assertEqual(self.categories("k.pem", f"-----BEGIN {kind}-----"), ["secrets"], kind)

    def test_newer_token_kinds(self):
        for value in ("github_pat_" + "a1" * 30, "ASIA" + "A1" * 8):
            self.assertEqual(self.categories("c.txt", value), ["secrets"], value)

    def test_package_json_that_is_a_list(self):
        self.assertEqual(self.categories("package.json", "[1]"), [])

    def test_dockerfile_variants(self):
        self.assertEqual(self.categories("Dockerfile.prod", "ADD --chown=a https://x/y /y"), ["containers"])

    def test_executable_script_with_shebang(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "tool.rb"
            path.write_text("#!/usr/bin/env ruby\n", encoding="utf-8")
            path.chmod(0o755)
            self.assertEqual(repo_shield.scan(Path(directory))["findings"], [])

class Slack(unittest.TestCase):
    def test_rule(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "a.txt"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("xoxb-" + "1234567890-abcdef", encoding="utf-8")
            report = repo_shield.scan(Path(directory))
            self.assertIn("slack-token", " ".join(f["evidence"] for f in report["findings"]))

class Stripe(unittest.TestCase):
    def test_rule(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "a.txt"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("sk_live_" + "a" * 24, encoding="utf-8")
            report = repo_shield.scan(Path(directory))
            self.assertIn("stripe-live-key", " ".join(f["evidence"] for f in report["findings"]))

class Npm(unittest.TestCase):
    def test_rule(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / ".npmrc"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("npm_" + "a" * 36, encoding="utf-8")
            report = repo_shield.scan(Path(directory))
            self.assertIn("npm-token", " ".join(f["evidence"] for f in report["findings"]))

class Target(unittest.TestCase):
    def test_rule(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / ".github/workflows/ci.yml"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("on: pull_request_target\nref: ${{ github.event.pull_request.head.sha }}\n", encoding="utf-8")
            report = repo_shield.scan(Path(directory))
            self.assertIn("checks out code", " ".join(f["evidence"] for f in report["findings"]))

class Moving(unittest.TestCase):
    def test_rule(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / ".github/workflows/ci.yml"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("steps:\n  - uses: someone/thing@main\n", encoding="utf-8")
            report = repo_shield.scan(Path(directory))
            self.assertIn("moving branch", " ".join(f["evidence"] for f in report["findings"]))

class EnvFile(unittest.TestCase):
    def test_rule(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / ".env").write_text("A=1\n", encoding="utf-8")
            report = repo_shield.scan(Path(directory))
            self.assertIn("Environment file", " ".join(f["evidence"] for f in report["findings"]))

class Ignored(unittest.TestCase):
    def test_case(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / ".env").write_text("A=1\n", encoding="utf-8")
            (Path(directory) / ".gitignore").write_text(".env*\n", encoding="utf-8")
            report = repo_shield.scan(Path(directory))
            self.assertNotIn("Environment file", " ".join(f["evidence"] for f in report["findings"]))

class Lines(unittest.TestCase):
    def test_line_number(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "a.txt").write_text("one\ntwo\ntoken=abcdefghijklmnopqrstuvwxyz\n", encoding="utf-8")
            self.assertIn("line 3", repo_shield.scan(Path(directory))["findings"][0]["evidence"])

class MoreSecrets(unittest.TestCase):
    def test_database_url(self):
        with tempfile.TemporaryDirectory() as directory:
            url = "postgres://app:" + "s3cretpw@prod.example.com/x"
            (Path(directory) / "a.txt").write_text(url, encoding="utf-8")
            self.assertIn("database-password", repo_shield.scan(Path(directory))["findings"][0]["evidence"])
            (Path(directory) / "a.txt").write_text("postgres://app:${PASSWORD}@prod/x", encoding="utf-8")
            self.assertEqual(repo_shield.scan(Path(directory))["findings"], [])

class Exclude(unittest.TestCase):
    def test_excluded_path(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "docs").mkdir()
            (Path(directory) / "docs" / "a.txt").write_text("token=abcdefghijklmnopqrstuvwxyz", encoding="utf-8")
            self.assertEqual(repo_shield.scan(Path(directory), ["docs/*"])["findings"], [])

class ExcludeFolder(unittest.TestCase):
    def test_a_folder_name_leaves_out_everything_in_it(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "docs" / "deep").mkdir(parents=True)
            (root / "docs" / "deep" / "a.txt").write_text("token=abcdefghijklmnopqrstuvwxyz", encoding="utf-8")
            (root / "docs.txt").write_text("token=abcdefghijklmnopqrstuvwxyz", encoding="utf-8")
            for name in ("docs", "docs/", "./docs/", "docs/deep"):
                found = [f["path"] for f in repo_shield.scan(root, [name])["findings"]]
                self.assertEqual(found, ["docs.txt"], name)

class FailOn(unittest.TestCase):
    def test_never_always_passes(self):
        import contextlib, io, sys, tempfile, repo_shield
        from unittest import mock
        with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(io.StringIO()):
            with mock.patch.object(sys, "argv", ["repo-shield", folder, "--fail-on", "never"]):
                self.assertEqual(repo_shield.main(), 0)

class DeeplyNested(unittest.TestCase):
    def test_no_crash(self):
        import contextlib, io, sys, tempfile, repo_shield
        from pathlib import Path
        from unittest import mock
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "package.json").write_text("[" * 100000)
            self.assertIn("score", repo_shield.scan(Path(folder), []))


class Scan(unittest.TestCase):
    def secrets(self, name, text):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
            return [f for f in repo_shield.scan(Path(folder))["findings"] if f["category"] == "secrets"]

class Environments(Scan):
    def test_installed_packages_are_not_scanned(self):
        for folder in (".venv", "venv", ".tox"):
            self.assertEqual(self.secrets(f"{folder}/lib/x.py", 'password="abcdefgh1234567"'), [], folder)

class CodeReferences(Scan):
    def test_reading_a_value_is_not_holding_one(self):
        code = ('token = request.headers.get("x")\npassword = os.environ.get("PW")\n'
                'secret_key = settings.SECRET_KEY\napi_key = load_api_key_from_vault\n')
        self.assertEqual(self.secrets("app.py", code), [])
        self.assertEqual(self.secrets("app.ts", "const token = process.env.API_TOKEN;\n"), [])

    def test_a_written_value_after_a_reference_is_still_found(self):
        found = self.secrets("app.py", 'token = config.api.token\npassword = "correcthorsebattery"\n')
        self.assertIn("line 2", found[0]["evidence"])
        self.assertTrue(self.secrets("settings.ini", "password=correcthorsebattery\n"))

class Placeholders(Scan):
    def test_stand_ins_are_not_secrets(self):
        for value in ("your-api-key-here", "changeme123456", "replace_with_token", "xxxxxxxxxxxxxxxx"):
            self.assertEqual(self.secrets("config.yml", f"api_key: {value}\n"), [], value)
        self.assertTrue(self.secrets("config.yml", "api_key: k9Qm2xVbT7pLw4Rn\n"))

class CallsInNotes(Scan):
    def test_a_call_quoted_in_a_document_is_not_a_secret(self):
        self.assertEqual(self.secrets("NOTES.md", "such as `token = request.headers.get(x)`\n"), [])

class KeyNames(Scan):
    def test_secret_key_settings_are_found(self):
        for name in ("AWS_SECRET_ACCESS_KEY", "SECRET_KEY", "secretAccessKey"):
            self.assertTrue(self.secrets("app.ini", f"{name}=" + "notreal9" * 4 + "\n"), name)
class QuotedNames(Scan):
    def test_secrets_in_json(self):
        for text in ('{"apiKey": "' + "a1b2c3d4" * 4 + '"}', "{'password': 'q9w8e7r6q9w8e7r6'}"):
            self.assertTrue(self.secrets("settings.json", text), text)

    def test_field_names_are_not_secrets(self):
        for text in ('{"token": "access_token_field"}', '{"password": "#/components/schemas/Password1"}',
                     '{"api_key": "your_api_key_1234"}'):
            self.assertEqual(self.secrets("schema.json", text), [], text)
class Terraform(Scan):
    def test_a_variable_is_not_a_password(self):
        text = "password = var.database_password\ntoken = module.auth.service_token\n"
        self.assertEqual(self.secrets("main.tf", text), [])
        self.assertTrue(self.secrets("main.tf", 'password = "correcthorsebattery"\n'))
class WorkflowDownloads(unittest.TestCase):
    def found(self, command):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, ".github", "workflows", "ci.yml")
            path.parent.mkdir(parents=True)
            path.write_text(f"jobs:\n  a:\n    steps:\n      - run: {command}\n")
            return [f["evidence"] for f in repo_shield.scan(Path(folder))["findings"]]

    def test_ways_of_running_a_download(self):
        for command in ("curl -sSL https://x.test/i | sudo -E bash -", "bash <(curl -s https://x.test/i)",
                        '/bin/bash -c "$(curl -fsSL https://x.test/i)"'):
            self.assertIn("Workflow downloads and pipes content to a shell", self.found(command), command)

    def test_a_fallback_is_not_a_pipe(self):
        self.assertEqual(self.found("curl -f http://localhost || sh stop.sh"), [])
class BuildFileNames(unittest.TestCase):
    def test_named_dockerfiles_are_checked(self):
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, "api.Dockerfile").write_text("ADD https://x.test/a.tgz /tmp/\n")
            found = repo_shield.scan(Path(folder))["findings"]
            self.assertEqual([f["category"] for f in found], ["containers"])
class DockerDownloads(unittest.TestCase):
    def found(self, text):
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, "Dockerfile").write_text(text)
            return [f["evidence"] for f in repo_shield.scan(Path(folder))["findings"]]

    def test_a_piped_download_in_a_build(self):
        warning = "Docker build downloads and pipes content to a shell"
        self.assertEqual(self.found("RUN curl -fsSL https://x.test/i \\\n  | sh\n"), [warning])
        self.assertEqual(self.found("# RUN curl https://x.test/i | sh\nRUN curl -O https://x.test/i\n"), [])



class EnvFileAndQuoteTests(unittest.TestCase):
    def test_env_names(self):
        is_env_file = repo_shield.is_env_file
        for name in (".env", ".env.prod", ".env.development.local"):
            self.assertTrue(is_env_file(name), name)
        for name in (".env.example", ".env.local.template", ".envrc", "env.py"):
            self.assertFalse(is_env_file(name), name)

    def test_quoted_moving_branch(self):
        with tempfile.TemporaryDirectory() as folder:
            flows = Path(folder) / ".github" / "workflows"
            flows.mkdir(parents=True)
            (flows / "w.yml").write_text('  - uses: "actions/checkout@main"\n', encoding="utf-8")
            found = [f["evidence"] for f in repo_shield.scan(Path(folder))["findings"]]
        self.assertIn("Action follows a moving branch: actions/checkout@main", found)


class MarkdownTests(unittest.TestCase):
    def output(self, *flags):
        import contextlib, io, tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / ".env").write_text("PASSWORD=abcdefghij1234\n", encoding="utf-8")
            target = folder
            with contextlib.redirect_stdout(io.StringIO()) as out:
                repo_shield.main([str(target), *flags])
        return out.getvalue()

    def test_table(self):
        out = self.output("--markdown")
        self.assertTrue(out.startswith("| Severity | Where |"), out)
        self.assertGreater(len(out.splitlines()), 2)


class AnnotationTests(unittest.TestCase):
    def output(self, *flags):
        import contextlib, io, tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / ".env").write_text("PASSWORD=abcdefghij1234\n", encoding="utf-8")
            target = folder
            with contextlib.redirect_stdout(io.StringIO()) as out:
                repo_shield.main([str(target), *flags])
        return out.getvalue()

    def test_commands(self):
        lines = self.output("--github").splitlines()
        self.assertTrue(lines)
        for line in lines:
            self.assertRegex(line, r"^::(error|warning|notice) file=[^\n]+::")


class SarifTests(unittest.TestCase):
    def output(self, *flags):
        import contextlib, io, tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / ".env").write_text("PASSWORD=abcdefghij1234\n", encoding="utf-8")
            target = folder
            with contextlib.redirect_stdout(io.StringIO()) as out:
                repo_shield.main([str(target), *flags])
        return out.getvalue()

    def test_shape(self):
        import json
        run = json.loads(self.output("--sarif"))["runs"][0]
        rules = {rule["id"] for rule in run["tool"]["driver"]["rules"]}
        self.assertTrue(run["results"])
        for result in run["results"]:
            self.assertIn(result["ruleId"], rules)
            self.assertGreaterEqual(result["locations"][0]["physicalLocation"]["region"]["startLine"], 1)


class BaselineTests(unittest.TestCase):
    def test_known_findings_are_hidden_and_new_ones_are_not(self):
        import contextlib, io, json, tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            (folder / ".env").write_text("PASSWORD=abcdefghij1234\n", encoding="utf-8")
            target = folder
            known = str(folder / "baseline.json")

            def run(*flags):
                with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
                    code = repo_shield.main([str(target), *flags])
                return code, out.getvalue()

            self.assertEqual(run("--write-baseline", known)[0], 0)
            code, out = run("--baseline", known, "--json")
            self.assertEqual(code, 0)
            reports = json.loads(out)
            self.assertEqual((reports)["findings"], [])
            entries = json.loads(Path(known).read_text())
            Path(known).write_text(json.dumps(entries[1:]))
            code, out = run("--baseline", known, "--json", "--fail-on", "low")
            self.assertEqual(code, 1)
            Path(known).write_text("not json")
            self.assertEqual(run("--baseline", known)[0], 2)


class LocalEnvTests(unittest.TestCase):
    def test_only_an_env_file_that_could_be_committed_is_read(self):
        import subprocess
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / ".gitignore").write_text(".env\n", encoding="utf-8")
            (root / ".env").write_text("PASSWORD=abcdefghij1234\n", encoding="utf-8")
            (root / ".env.example").write_text("PASSWORD=\n", encoding="utf-8")
            git = ["git", "-C", directory]
            subprocess.run([*git, "init", "-q"], check=True)
            subprocess.run([*git, "add", ".gitignore", ".env.example"], check=True)
            self.assertEqual(repo_shield.scan(root)["findings"], [])
            subprocess.run([*git, "add", "-f", ".env"], check=True)
            found = [f["path"] for f in repo_shield.scan(root)["findings"]]
            self.assertEqual(found, [".env"])


class CommentedWorkflowTests(unittest.TestCase):
    def test_commented_lines_are_not_reported(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            workflows = root / ".github" / "workflows"
            workflows.mkdir(parents=True)
            (workflows / "ci.yml").write_text(
                "on: push\n# permissions: write-all\njobs:\n  a:\n    steps:\n"
                "      # - run: curl https://example.com/i.sh | sh\n", encoding="utf-8")
            self.assertEqual(repo_shield.scan(root)["findings"], [])


class EverySecretTests(unittest.TestCase):
    def test_each_secret_in_a_file_is_reported_once(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            first, second = "ghp_" + "a1" * 18, "ghp_" + "b2" * 18
            (root / "config.txt").write_text(
                f"token: {first}\nAWS=AKIA{'Q7' * 8}\nold: {second}\nagain: {first}\n", encoding="utf-8")
            found = [f["evidence"] for f in repo_shield.scan(root)["findings"]]
            self.assertEqual(found, ["github-token pattern detected on line 1",
                                     "aws-access-key pattern detected on line 2",
                                     "github-token pattern detected on line 3"])

    def test_a_new_secret_is_not_hidden_by_one_in_the_baseline(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            baseline = str(Path(directory) / "baseline.json")
            config = root / "config.txt"
            config.write_text("token: ghp_" + "a1" * 18 + "\n", encoding="utf-8")
            with contextlib.redirect_stderr(io.StringIO()):
                repo_shield.main([str(root), "--write-baseline", baseline])
            with config.open("a", encoding="utf-8") as handle:
                handle.write("other: ghp_" + "b2" * 18 + "\n")
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(repo_shield.main([str(root), "--baseline", baseline, "--json"]), 1)
            self.assertEqual(len(json.loads(out.getvalue())["findings"]), 1)


class AllowCommentTests(unittest.TestCase):
    def test_a_marked_line_is_left_out_and_counted(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            token = "ghp_" + "a1" * 18
            (root / "a.py").write_text(
                f'FAKE = "{token}"  # repo-shield: allow\nREAL = "{token}"\n', encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
                repo_shield.main([str(root), "--json"])
            report = json.loads(out.getvalue())
            self.assertEqual([f["evidence"] for f in report["findings"]],
                             ["github-token pattern detected on line 2"])
            self.assertEqual(report["allowed_secrets"], 1)
            self.assertIn("Left out 1 secret(s)", err.getvalue())


class DatabaseHostTests(Scan):
    def test_a_host_that_only_starts_like_a_local_one_is_reported(self):
        url = "postgres://admin:S3cretPass9@{}:5432/prod\n"
        rule = dict(repo_shield.SECRET_RULES)["database-password"]
        for host in ("db.internal", "db-prod.example.com", "localhost.example.com"):
            self.assertTrue(rule.search(url.format(host)), host)
        for host in ("db", "localhost", "127.0.0.1"):
            self.assertFalse(rule.search(url.format(host)), host)


class SlackWebhookTests(unittest.TestCase):
    def test_a_webhook_address_is_a_secret(self):
        url = "https://hooks.slack.com/services/" + "T01234567/B01234567/" + "a1B2" * 6
        names = [name for name, rule in repo_shield.SECRET_RULES if rule.search(url)]
        self.assertEqual(names, ["slack-webhook"])


class NestedKeyTests(Scan):
    def test_a_key_on_the_next_line_is_not_a_secret(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "pod.yaml").write_text(
                "- serviceAccountToken:\n    expirationSeconds: 3600\n"
                "password:\n  secretKeyRef:\n    name: db\n")
            self.assertEqual(repo_shield.scan(root)["findings"], [])
            (root / "pod.yaml").write_text("password:\n  " + "a1b2c3d4" * 2 + "\n")
            self.assertEqual(len(repo_shield.scan(root)["findings"]), 1)


class PunctuatedPasswordTests(Scan):
    def found(self, name, line):
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / name).write_text(line + "\n")
            return [f["evidence"].split()[0] for f in repo_shield.scan(Path(folder))["findings"]]

    def test_a_quoted_password_with_punctuation_is_reported(self):
        value = "Tr0ub4dor" + "&3horse!"
        for name, line in (("a.py", 'DB_PASSWORD = "{}"'), ("a.json", '{{"password": "{}"}}'),
                           ("a.go", "password := \"{}\""), ("a.yml", "  passwd: '{}'")):
            self.assertEqual(self.found(name, line.format(value)), ["quoted-password"], line)

    def test_templates_selectors_and_patterns_are_not(self):
        for value in ("${DB_PASS_1}!", "{{ vault1 }}", "#login_password1!", "%s:%s@host1",
                      "^(?=.*[0-9]).{8,}$", "input[name=pw1]", "ChangeMe123!", "Enter password 1!"):
            self.assertEqual(self.found("a.py", 'password = "' + value + '"'), [], value)


if __name__ == "__main__":
    unittest.main()
