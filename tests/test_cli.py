import json

from tf_sensitive_output_lint.cli import EXIT_FINDINGS, EXIT_OK, EXIT_USAGE, main


def run(capsys, *argv):
    code = main(list(argv))
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_clean_example_exits_zero_with_one_line(capsys, examples_dir):
    code, out, err = run(capsys, "--path", str(examples_dir / "clean"))
    assert code == EXIT_OK
    assert err == ""
    assert out.strip() == "No sensitive output leaks found in 1 file(s)."


def test_leaky_example_reports_every_check(capsys, examples_dir):
    code, out, _ = run(capsys, "--path", str(examples_dir / "leaky"), "--format", "json")
    assert code == EXIT_FINDINGS
    payload = json.loads(out)
    by_check = payload["summary"]["by_check"]
    assert by_check == {
        "SECRET_ATTRIBUTE_LEAK": 3,
        "SENSITIVE_IN_DESCRIPTION": 1,
        "SENSITIVE_VAR_LEAK": 1,
        "SUSPICIOUS_OUTPUT_NAME": 1,
        "WHOLE_RESOURCE_EXPORT": 1,
    }
    assert payload["files_scanned"] == 1
    assert payload["warnings"] == []


def test_module_reexport_example(capsys, examples_dir):
    code, out, _ = run(capsys, "--path", str(examples_dir / "module-reexport"), "--format", "json")
    assert code == EXIT_FINDINGS
    findings = json.loads(out)["findings"]
    assert [f["check"] for f in findings] == ["MODULE_OUTPUT_UNMARKED"]


def test_fail_on_high_ignores_a_medium_finding(capsys, examples_dir):
    code, _, _ = run(
        capsys,
        "--path",
        str(examples_dir / "module-reexport"),
        "--fail-on",
        "high",
    )
    assert code == EXIT_OK


def test_fail_on_none_always_exits_zero(capsys, examples_dir):
    code, _, _ = run(capsys, "--path", str(examples_dir / "leaky"), "--fail-on", "none")
    assert code == EXIT_OK


def test_severity_floor_filters_output(capsys, examples_dir):
    code, out, _ = run(
        capsys, "--path", str(examples_dir / "leaky"), "--severity", "high", "--format", "json"
    )
    assert code == EXIT_FINDINGS
    severities = {f["severity"] for f in json.loads(out)["findings"]}
    assert severities == {"high"}


def test_only_and_skip_select_checks(capsys, examples_dir):
    _, out, _ = run(
        capsys,
        "--path",
        str(examples_dir / "leaky"),
        "--only",
        "SENSITIVE_VAR_LEAK",
        "--format",
        "json",
    )
    assert {f["check"] for f in json.loads(out)["findings"]} == {"SENSITIVE_VAR_LEAK"}

    _, out, _ = run(
        capsys,
        "--path",
        str(examples_dir / "leaky"),
        "--skip",
        "SECRET_ATTRIBUTE_LEAK,SUSPICIOUS_OUTPUT_NAME",
        "--format",
        "json",
    )
    checks = {f["check"] for f in json.loads(out)["findings"]}
    assert "SECRET_ATTRIBUTE_LEAK" not in checks
    assert "SUSPICIOUS_OUTPUT_NAME" not in checks


def test_unknown_check_id_is_a_usage_error(capsys, examples_dir):
    code, _, err = run(capsys, "--path", str(examples_dir / "leaky"), "--only", "NOPE")
    assert code == EXIT_USAGE
    assert "unknown check id: NOPE" in err


def test_csv_and_sarif_render(capsys, examples_dir):
    _, csv_out, _ = run(capsys, "--path", str(examples_dir / "leaky"), "--format", "csv")
    header, first = csv_out.strip().splitlines()[:2]
    assert header.startswith("check,severity,file,line,output,reference,message")
    assert first.split(",")[0] in {
        "SECRET_ATTRIBUTE_LEAK",
        "SENSITIVE_VAR_LEAK",
        "WHOLE_RESOURCE_EXPORT",
        "SENSITIVE_IN_DESCRIPTION",
        "SUSPICIOUS_OUTPUT_NAME",
    }

    _, sarif_out, _ = run(capsys, "--path", str(examples_dir / "leaky"), "--format", "sarif")
    sarif = json.loads(sarif_out)
    assert sarif["version"] == "2.1.0"
    run_block = sarif["runs"][0]
    assert run_block["results"]
    assert {r["level"] for r in run_block["results"]} <= {"error", "warning", "note"}
    assert len(run_block["tool"]["driver"]["rules"]) == 5
    assert run_block["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] > 0


def test_stdin_is_linted(capsys, monkeypatch):
    import io

    monkeypatch.setattr(
        "sys.stdin",
        io.StringIO(
            'variable "p" {\n  sensitive = true\n}\noutput "p" {\n  value = var.p\n}\n'
        ),
    )
    code, out, _ = run(capsys, "--path", "-", "--format", "json")
    assert code == EXIT_FINDINGS
    findings = json.loads(out)["findings"]
    assert findings[0]["file"] == "<stdin>"


def test_missing_path_exits_two(capsys, tmp_path):
    code, _, err = run(capsys, "--path", str(tmp_path / "nope"))
    assert code == EXIT_USAGE
    assert "no such file or directory" in err


def test_directory_without_tf_files_exits_two(capsys, tmp_path):
    (tmp_path / "readme.md").write_text("nothing here", encoding="utf-8")
    code, out, err = run(capsys, "--path", str(tmp_path))
    assert code == EXIT_USAGE
    assert "no .tf files found" in err
    assert "Traceback" not in err
    assert out == ""


def test_exclude_glob_skips_vendored_directories(capsys, tmp_path):
    (tmp_path / ".terraform" / "modules" / "db").mkdir(parents=True)
    (tmp_path / ".terraform" / "modules" / "db" / "main.tf").write_text(
        'variable "p" {\n  sensitive = true\n}\noutput "p" {\n  value = var.p\n}\n', encoding="utf-8"
    )
    (tmp_path / "main.tf").write_text('output "ok" {\n  value = 1\n}\n', encoding="utf-8")

    code, _, _ = run(capsys, "--path", str(tmp_path))
    assert code == EXIT_FINDINGS

    code, out, _ = run(capsys, "--path", str(tmp_path), "--exclude", ".terraform", "--format", "json")
    assert code == EXIT_OK
    assert json.loads(out)["files_scanned"] == 1


def test_extra_rules_file_extends_the_table(capsys, tmp_path):
    (tmp_path / "main.tf").write_text(
        'resource "acme_vault_token" "ci" {\n  role = "ci"\n}\n'
        '\noutput "t" {\n  value = acme_vault_token.ci.token\n}\n',
        encoding="utf-8",
    )
    code, _, _ = run(capsys, "--path", str(tmp_path), "--format", "json")
    assert code == EXIT_OK

    rules = tmp_path / "rules.json"
    rules.write_text(json.dumps({"secret_attributes": {"acme_vault_token": ["token"]}}), encoding="utf-8")
    code, out, _ = run(capsys, "--path", str(tmp_path), "--rules", str(rules), "--format", "json")
    assert code == EXIT_FINDINGS
    assert json.loads(out)["findings"][0]["check"] == "SECRET_ATTRIBUTE_LEAK"


def test_rules_mode_replace_drops_the_builtin_table(capsys, tmp_path):
    (tmp_path / "main.tf").write_text(
        'resource "aws_db_instance" "main" {\n  password = "x"\n}\n'
        '\noutput "pw" {\n  value = aws_db_instance.main.password\n}\n',
        encoding="utf-8",
    )
    rules = tmp_path / "rules.json"
    rules.write_text(json.dumps({"secret_attributes": {"acme_thing": ["token"]}}), encoding="utf-8")
    code, _, _ = run(
        capsys, "--path", str(tmp_path), "--rules", str(rules), "--rules-mode", "replace"
    )
    assert code == EXIT_OK


def test_broken_rules_file_is_a_usage_error(capsys, tmp_path):
    (tmp_path / "main.tf").write_text('output "a" {\n  value = 1\n}\n', encoding="utf-8")
    rules = tmp_path / "rules.json"
    rules.write_text("{not json", encoding="utf-8")
    code, _, err = run(capsys, "--path", str(tmp_path), "--rules", str(rules))
    assert code == EXIT_USAGE
    assert "cannot load rules" in err


def test_unclosed_brace_warns_on_stderr_and_exit_follows_findings(capsys, tmp_path):
    (tmp_path / "broken.tf").write_text('output "b" {\n  value = var.p\n', encoding="utf-8")
    (tmp_path / "good.tf").write_text(
        'variable "p" {\n  sensitive = true\n}\noutput "p" {\n  value = var.p\n}\n', encoding="utf-8"
    )
    code, out, err = run(capsys, "--path", str(tmp_path))
    assert code == EXIT_FINDINGS
    assert "warning:" in err and "unclosed block" in err
    assert "SENSITIVE_VAR_LEAK" in out


def test_list_checks(capsys):
    code, out, _ = run(capsys, "--list-checks")
    assert code == EXIT_OK
    assert "SENSITIVE_VAR_LEAK" in out
    assert "REDUNDANT_SENSITIVE" in out
    assert "--include-redundant" in out


def test_table_output_shows_location_and_message(capsys, examples_dir):
    _, out, _ = run(capsys, "--path", str(examples_dir / "leaky"))
    assert "SEVERITY" in out and "CHECK" in out
    assert "main.tf:" in out
    assert "finding(s) in 1 file(s)" in out
