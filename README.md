# tf-sensitive-output-lint

[![ci](https://github.com/moveeeax/tf-sensitive-output-lint/actions/workflows/ci.yml/badge.svg)](https://github.com/moveeeax/tf-sensitive-output-lint/actions/workflows/ci.yml)
[![python](https://img.shields.io/badge/python-3.11%20%7C%203.12-blue)](pyproject.toml)
[![license](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Terraform will print a database password to stdout if an `output` block forgets
`sensitive = true`, and nothing in the toolchain stops it. `terraform validate` accepts the
block, `terraform plan` prints the value, and from then on the secret lives in the CI log,
in the plan artifact, in the JSON state and in every consumer of the module's outputs.

`tf-sensitive-output-lint` reads the HCL as text, works out which outputs touch a secret,
and fails the build on the ones that are not marked. No `terraform init`, no providers, no
state, no credentials, no network.

```console
$ tf-sensitive-output-lint --path examples/leaky
SEVERITY  CHECK                     LOCATION                   OUTPUT          REFERENCE
--------  ------------------------  -------------------------  --------------  -----------------------------------------------
high      SENSITIVE_VAR_LEAK        examples/leaky/main.tf:33  password_in     var.db_password
high      SECRET_ATTRIBUTE_LEAK     examples/leaky/main.tf:38  db_password     aws_db_instance.main.password
medium    WHOLE_RESOURCE_EXPORT     examples/leaky/main.tf:43  ci_key          aws_iam_access_key.ci
high      SECRET_ATTRIBUTE_LEAK     examples/leaky/main.tf:48  connection      aws_db_instance.main.password (via local.creds)
high      SECRET_ATTRIBUTE_LEAK     examples/leaky/main.tf:56  ca_key          tls_private_key.ca.private_key_pem
medium    SENSITIVE_IN_DESCRIPTION  examples/leaky/main.tf:61  bootstrap_hint  description
low       SUSPICIOUS_OUTPUT_NAME    examples/leaky/main.tf:67  service_token   -

7 finding(s) in 1 file(s): 4 high, 2 medium, 1 low
$ echo $?
1
```

## Install

```bash
pip install git+https://github.com/moveeeax/tf-sensitive-output-lint
```

Python 3.11+, standard library only.

## How it works

Three passes over the text, no HCL library:

1. Comments (`#`, `//`, `/* */`) and heredoc bodies are blanked out, newline for newline, so
   a commented-out output is never a finding and every reported line number still matches
   the file on disk.
2. A brace matcher splits the top-level blocks and reads their `name = expression` pairs.
   Expressions are read to the newline that closes them at bracket depth zero, so
   `value = { host = ..., auth = local.creds }` spread over five lines is one expression
   rather than a truncated first line.
3. Each output's expression is scanned for addresses — `var.x`, `local.x`,
   `aws_db_instance.main.password`, `data.aws_ssm_parameter.k.value`, `module.db.password`,
   with `[*]` and `["key"]` segments dropped. `local.*` references are followed one level
   into the `locals` block of the same directory, which is where leaks usually hide.

Then the checks run against the model: which variables are declared `sensitive`, which
attributes are on the known-secret list, which resource types carry a secret at all.

## Checks

| id | severity | what it catches |
| --- | --- | --- |
| `SENSITIVE_VAR_LEAK` | high | output exports a `sensitive = true` variable without the marker |
| `SECRET_ATTRIBUTE_LEAK` | high | output exports a known-secret attribute (`aws_db_instance.password`, `tls_private_key.private_key_pem`, `random_password.result`, …) |
| `WHOLE_RESOURCE_EXPORT` | medium | output exports a bare resource object whose type carries a secret attribute |
| `SENSITIVE_IN_DESCRIPTION` | medium | the `description` literal contains an access key id, a PEM key, a token or an inline password |
| `MODULE_OUTPUT_UNMARKED` | medium | output re-exports a `module.*` output that is `sensitive = true` in a module inside the scanned tree |
| `SUSPICIOUS_OUTPUT_NAME` | low | the name says `password`/`secret`/`token`/`private_key` and nothing in the value could be resolved |
| `REDUNDANT_SENSITIVE` | info | `sensitive = true` with no sensitive reference (opt-in, `--include-redundant`) |

`tf-sensitive-output-lint --list-checks` prints the same table.

## Usage

```bash
# whole tree, human-readable
tf-sensitive-output-lint --path ./terraform

# gate a pipeline on the serious ones only
tf-sensitive-output-lint --path ./modules --fail-on high

# GitHub code scanning
tf-sensitive-output-lint --path . --format sarif --fail-on none > tf-outputs.sarif

# a provider the built-in table does not know about
tf-sensitive-output-lint --path . --rules examples/company-rules.json

# one file, or stdin
tf-sensitive-output-lint --path outputs.tf
cat outputs.tf | tf-sensitive-output-lint --path -
```

Flags: `--path` (repeatable, default `.`, `-` for stdin), `--exclude GLOB` (repeatable),
`--format table|json|csv|sarif`, `--severity` as a reporting floor, `--only`/`--skip` by
check id, `--fail-on high|medium|low|none` (default `medium`), `--rules FILE` with
`--rules-mode merge|replace`, `--include-redundant`, `--list-checks`.

Exit codes: `0` nothing at or above `--fail-on`, `1` something was found, `2` a path is
unreadable, no `.tf` file was found, or the rules file is broken.

### Extending the secret list

The known-secret table is [a JSON file in the package](tf_sensitive_output_lint/data/secret_attributes.json),
so a private provider's secret attribute is one file away rather than a fork:

```json
{
  "secret_attributes": {
    "acme_vault_token": ["token", "renewal_token"]
  }
}
```

`--rules` merges by default; `--rules-mode replace` swaps the built-in table out entirely.

### pre-commit

```yaml
repos:
  - repo: https://github.com/moveeeax/tf-sensitive-output-lint
    rev: v0.1.0
    hooks:
      - id: tf-sensitive-output-lint
```

The hook runs with `--fail-on high`, which is the setting that will not argue with you on a
Friday afternoon.

## Development

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pytest
```

The fixtures under [`examples/`](examples) double as test data: `clean/` must exit 0,
`leaky/` must report every check, `module-reexport/` covers the cross-module case.

## License

MIT
