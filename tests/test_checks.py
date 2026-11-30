"""Acceptance-level behaviour of each check."""

SENSITIVE_VAR = 'variable "db_password" {\n  type      = string\n  sensitive = true\n}\n'
PLAIN_VAR = 'variable "region" {\n  type    = string\n  default = "eu-central-1"\n}\n'
DB = 'resource "aws_db_instance" "main" {\n  password = var.db_password\n}\n'


def ids(findings):
    return [f.check for f in findings]


def test_sensitive_variable_leak_is_one_finding_at_the_output_line(lint):
    findings = lint({"main.tf": SENSITIVE_VAR + '\noutput "db" {\n  value = var.db_password\n}\n'})
    assert ids(findings) == ["SENSITIVE_VAR_LEAK"]
    assert findings[0].line == 6
    assert findings[0].output == "db"
    assert findings[0].reference == "var.db_password"
    assert findings[0].severity == "high"


def test_marking_the_output_sensitive_clears_the_finding(lint):
    findings = lint(
        {"main.tf": SENSITIVE_VAR + '\noutput "db" {\n  value     = var.db_password\n  sensitive = true\n}\n'}
    )
    assert findings == []


def test_secret_attribute_leak_needs_no_variable(lint):
    findings = lint({"main.tf": DB + '\noutput "pw" {\n  value = aws_db_instance.main.password\n}\n'})
    assert ids(findings) == ["SECRET_ATTRIBUTE_LEAK"]
    assert "known-secret" in findings[0].message


def test_non_secret_attribute_on_the_same_resource_is_silent(lint):
    findings = lint({"main.tf": DB + '\noutput "ep" {\n  value = aws_db_instance.main.endpoint\n}\n'})
    assert findings == []


def test_whole_resource_export_names_the_secret_attribute(lint):
    findings = lint(
        {
            "main.tf": 'resource "aws_iam_access_key" "ci" {\n  user = "ci"\n}\n'
            '\noutput "key" {\n  value = aws_iam_access_key.ci\n}\n'
        }
    )
    assert ids(findings) == ["WHOLE_RESOURCE_EXPORT"]
    assert findings[0].severity == "medium"
    assert "secret" in findings[0].message
    assert "ses_smtp_password_v4" in findings[0].message


def test_secret_reached_through_a_local_is_still_reported(lint):
    findings = lint(
        {
            "main.tf": DB
            + "\nlocals {\n  creds = {\n    pw = aws_db_instance.main.password\n  }\n}\n"
            + '\noutput "conn" {\n  value = {\n    host = aws_db_instance.main.endpoint\n'
            "    auth = local.creds\n  }\n}\n"
        }
    )
    assert ids(findings) == ["SECRET_ATTRIBUTE_LEAK"]
    assert findings[0].reference == "aws_db_instance.main.password (via local.creds)"


def test_locals_in_another_directory_are_not_in_scope(lint):
    findings = lint(
        {
            "root/main.tf": '\noutput "conn" {\n  value = local.creds\n}\n',
            "other/main.tf": DB + "\nlocals {\n  creds = aws_db_instance.main.password\n}\n",
        }
    )
    assert findings == []


def test_module_reexport_of_a_sensitive_output(lint):
    findings = lint(
        {
            "main.tf": 'module "db" {\n  source = "./modules/db"\n}\n'
            '\noutput "db_password" {\n  value = module.db.password\n}\n'
            '\noutput "db_endpoint" {\n  value = module.db.endpoint\n}\n',
            "modules/db/outputs.tf": 'output "password" {\n  value     = "x"\n  sensitive = true\n}\n'
            '\noutput "endpoint" {\n  value = "y"\n}\n',
        }
    )
    assert ids(findings) == ["MODULE_OUTPUT_UNMARKED"]
    assert findings[0].output == "db_password"


def test_registry_module_source_is_not_guessed_at(lint):
    findings = lint(
        {
            "main.tf": 'module "db" {\n  source = "terraform-aws-modules/rds/aws"\n}\n'
            '\noutput "endpoint" {\n  value = module.db.endpoint\n}\n'
        }
    )
    assert findings == []


def test_secret_literal_in_description(lint):
    findings = lint(
        {
            "main.tf": PLAIN_VAR
            + '\noutput "region" {\n  value       = var.region\n'
            '  description = "bootstrap password=S3cr3tBootstrapValue99"\n}\n'
        }
    )
    assert ids(findings) == ["SENSITIVE_IN_DESCRIPTION"]
    assert findings[0].reference == "description"


def test_ordinary_description_is_silent(lint):
    findings = lint(
        {
            "main.tf": PLAIN_VAR
            + '\noutput "region" {\n  value       = var.region\n'
            '  description = "Region the stack is deployed into."\n}\n'
        }
    )
    assert findings == []


def test_suspicious_name_only_when_nothing_resolved(lint):
    findings = lint({"main.tf": 'output "service_token" {\n  value = file("token.txt")\n}\n'})
    assert ids(findings) == ["SUSPICIOUS_OUTPUT_NAME"]
    assert findings[0].severity == "low"


def test_suspicious_name_is_suppressed_when_a_real_finding_exists(lint):
    findings = lint({"main.tf": DB + '\noutput "db_password" {\n  value = aws_db_instance.main.password\n}\n'})
    assert ids(findings) == ["SECRET_ATTRIBUTE_LEAK"]


def test_suspicious_name_is_suppressed_when_the_reference_resolves_cleanly(lint):
    findings = lint({"main.tf": PLAIN_VAR + '\noutput "token_region" {\n  value = var.region\n}\n'})
    assert findings == []


def test_redundant_sensitive_is_opt_in(lint):
    files = {"main.tf": PLAIN_VAR + '\noutput "region" {\n  value     = var.region\n  sensitive = true\n}\n'}
    assert lint(files) == []
    findings = lint(files, include_redundant=True)
    assert ids(findings) == ["REDUNDANT_SENSITIVE"]
    assert findings[0].severity == "info"


def test_commented_out_output_is_not_a_finding(lint):
    findings = lint(
        {
            "main.tf": SENSITIVE_VAR
            + '\n# output "db" {\n#   value = var.db_password\n# }\n'
            + '\n/* output "db2" {\n  value = var.db_password\n} */\n'
        }
    )
    assert findings == []


def test_output_inside_a_heredoc_is_not_a_finding(lint):
    findings = lint(
        {
            "main.tf": SENSITIVE_VAR
            + '\noutput "docs" {\n  value = <<-EOT\n    output "db" {\n'
            "      value = var.db_password\n    }\n  EOT\n}\n"
        }
    )
    assert findings == []


def test_data_source_secret_attribute(lint):
    findings = lint(
        {
            "main.tf": 'data "aws_secretsmanager_secret_version" "db" {\n  secret_id = "db"\n}\n'
            '\noutput "pw" {\n  value = data.aws_secretsmanager_secret_version.db.secret_string\n}\n'
        }
    )
    assert ids(findings) == ["SECRET_ATTRIBUTE_LEAK"]


def test_unclosed_brace_warns_but_other_files_still_lint(write_tree):
    from tf_sensitive_output_lint import model as model_module
    from tf_sensitive_output_lint.checks import run
    from tf_sensitive_output_lint.rules import Rules

    root = write_tree(
        {
            "broken.tf": 'output "broken" {\n  value = var.db_password\n',
            "good.tf": SENSITIVE_VAR + '\noutput "db" {\n  value = var.db_password\n}\n',
        }
    )
    models = [model_module.parse_file(p) for p in sorted(root.rglob("*.tf"))]
    parsed = model_module.build(models)
    assert any("unclosed block" in w for w in parsed.warnings)
    findings = run(parsed, Rules.load())
    assert ids(findings) == ["SENSITIVE_VAR_LEAK"]
    assert findings[0].file.endswith("good.tf")


def test_findings_are_sorted_by_file_then_line(lint):
    findings = lint(
        {
            "b.tf": SENSITIVE_VAR + '\noutput "two" {\n  value = var.db_password\n}\n',
            "a.tf": 'output "one" {\n  value = var.db_password\n}\n',
        }
    )
    assert [f.output for f in findings] == ["one", "two"]
