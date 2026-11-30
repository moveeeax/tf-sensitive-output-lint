from tf_sensitive_output_lint import hcl


def test_strip_noise_blanks_comments_but_keeps_line_numbers():
    text = '\n'.join([
        '# leading hash comment',
        '// leading slash comment',
        'output "a" {',
        '  value = var.x  # trailing',
        '}',
    ])
    stripped = hcl.strip_noise(text)
    assert stripped.count("\n") == text.count("\n")
    assert "hash comment" not in stripped
    assert "slash comment" not in stripped
    assert "trailing" not in stripped
    blocks, warnings = hcl.split_blocks(stripped)
    assert warnings == []
    assert [b.line for b in blocks] == [3]


def test_strip_noise_handles_block_comments():
    text = 'a = 1\n/* output "secret" {\n  value = var.p\n} */\nb = 2\n'
    stripped = hcl.strip_noise(text)
    assert stripped.count("\n") == text.count("\n")
    assert hcl.split_blocks(stripped)[0] == []


def test_strip_noise_does_not_touch_hash_inside_string():
    stripped = hcl.strip_noise('value = "a#b//c"\n')
    assert stripped.strip() == 'value = "a#b//c"'


def test_heredoc_body_is_replaced_by_empty_literal():
    text = '\n'.join([
        'output "doc" {',
        '  value = <<-EOT',
        '    output "fake" {',
        '      value = aws_db_instance.main.password',
        '    }',
        '  EOT',
        '}',
        'output "real" {',
        '  value = var.x',
        '}',
    ])
    stripped = hcl.strip_noise(text)
    assert stripped.count("\n") == text.count("\n")
    assert "aws_db_instance" not in stripped
    blocks, _ = hcl.split_blocks(stripped)
    assert [b.label for b in blocks] == ["doc", "real"]
    assert [b.line for b in blocks] == [1, 8]


def test_split_blocks_reads_labels_and_bodies():
    text = 'resource "aws_db_instance" "main" {\n  password = var.p\n}\n'
    blocks, warnings = hcl.split_blocks(text)
    assert warnings == []
    assert blocks[0].type == "resource"
    assert blocks[0].labels == ["aws_db_instance", "main"]
    assert "password = var.p" in blocks[0].body


def test_unclosed_block_is_reported_and_skipped():
    text = 'output "ok" {\n  value = var.a\n}\n\noutput "broken" {\n  value = var.b\n'
    blocks, warnings = hcl.split_blocks(text)
    assert [b.label for b in blocks] == ["ok"]
    assert len(warnings) == 1
    assert "unclosed block" in warnings[0]
    assert "line 5" in warnings[0]


def test_parse_arguments_keeps_multiline_expression_whole():
    body = '\n'.join([
        '',
        '  value = {',
        '    host = aws_db_instance.main.endpoint',
        '    pw   = aws_db_instance.main.password',
        '  }',
        '  sensitive = false',
        '',
    ])
    args = hcl.parse_arguments(body, base_line=10)
    assert "aws_db_instance.main.password" in args["value"].value
    assert args["value"].value.endswith("}")
    assert args["sensitive"].is_true() is False
    assert args["value"].line == 11


def test_parse_arguments_handles_function_calls_across_lines():
    body = '\n  value = merge(\n    local.a,\n    local.b,\n  )\n'
    args = hcl.parse_arguments(body)
    assert args["value"].value == "merge(\n    local.a,\n    local.b,\n  )"


def test_parse_arguments_skips_nested_blocks():
    body = '\n  name = "x"\n  lifecycle {\n    ignore_changes = [tags]\n  }\n  other = 1\n'
    args = hcl.parse_arguments(body)
    assert set(args) == {"name", "other"}
    assert args["other"].value == "1"


def test_argument_literal_unquotes_only_plain_strings():
    args = hcl.parse_arguments('\n  a = "plain"\n  b = var.x\n')
    assert args["a"].literal() == "plain"
    assert args["b"].literal() is None
