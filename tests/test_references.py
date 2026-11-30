import pytest

from tf_sensitive_output_lint import references
from tf_sensitive_output_lint.references import DATA, LOCAL, MODULE, RESOURCE, UNKNOWN, VAR


@pytest.mark.parametrize(
    "expression,kind,type_,name,attr",
    [
        ("var.db_password", VAR, "", "db_password", ""),
        ("local.creds", LOCAL, "", "creds", ""),
        ("aws_db_instance.main.password", RESOURCE, "aws_db_instance", "main", "password"),
        ("data.aws_ssm_parameter.k.value", DATA, "aws_ssm_parameter", "k", "value"),
        ("module.db.password", MODULE, "", "db", "password"),
        ("aws_iam_access_key.ci", RESOURCE, "aws_iam_access_key", "ci", ""),
        ("some.thing", UNKNOWN, "", "some.thing", ""),
    ],
)
def test_classification(expression, kind, type_, name, attr):
    (ref,) = references.extract(expression)
    assert (ref.kind, ref.type, ref.name, ref.attr) == (kind, type_, name, attr)


def test_index_and_splat_segments_are_dropped():
    (ref,) = references.extract("aws_iam_access_key.ci[*].secret")
    assert ref.attr == "secret"
    (indexed,) = references.extract('aws_db_instance.main["a"].password')
    assert indexed.attr == "password"


def test_scoped_addresses_are_ignored():
    assert references.extract("each.value") == []
    assert references.extract("count.index") == []
    assert references.extract("path.module") == []


def test_interpolated_reference_is_found():
    refs = references.extract('"${aws_db_instance.main.password}-suffix"')
    assert [r.raw for r in refs] == ["aws_db_instance.main.password"]


def test_unknown_head_becomes_resource_when_declared():
    known = frozenset({("acme_thing", "x")})
    (ref,) = references.extract("acme_thing.x.token", known)
    assert ref.kind == RESOURCE
    assert ref.address == "acme_thing.x"


def test_references_are_deduplicated_in_order():
    refs = references.extract("[var.a, var.b, var.a]")
    assert [r.name for r in refs] == ["a", "b"]


def test_describe_mentions_the_local_it_came_through():
    (ref,) = references.extract("aws_db_instance.main.password", via="local.creds")
    assert ref.describe() == "aws_db_instance.main.password (via local.creds)"
