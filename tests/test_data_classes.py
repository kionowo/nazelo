"""Data-class catalog + field-level data-class enforcement."""
import json

from nazelo.data_classes import PUBLIC, classify_field, load_catalog
from nazelo.l7_proxy import Action, HostPolicy, enforce


def _post(body: bytes) -> bytes:
    return b"POST / HTTP/1.1\r\nHost: api\r\nContent-Length: %d\r\n\r\n%s" % (
        len(body), body)


def test_default_catalog_classifies_by_industry_class():
    assert classify_field("email") == "pii"
    assert classify_field("card_number") == "pci"
    assert classify_field("diagnosis") == "phi"
    assert classify_field("api_key") == "secret"
    assert classify_field("widget_count") == PUBLIC


def test_most_sensitive_class_wins():
    # a name that could look like PII but is a payment field -> PCI (more sensitive)
    assert classify_field("card_holder_name") == "pci"


def test_contract_blocks_forbidden_class():
    pol = HostPolicy(host="api", allowed_methods=("POST",),
                     blocked_data_classes=("phi", "secret"))
    assert enforce(_post(b'{"amount":5}'), pol).action is Action.ALLOW
    d = enforce(_post(b'{"diagnosis":"flu"}'), pol)
    assert d.action is Action.BLOCK and "phi" in d.reason
    assert enforce(_post(b'{"api_key":"x"}'), pol).action is Action.BLOCK
    # a class NOT in the block list is allowed
    assert enforce(_post(b'{"email":"a@b.c"}'), pol).action is Action.ALLOW


def test_catalog_is_customer_overridable(tmp_path):
    cat = tmp_path / "classes.json"
    cat.write_text(json.dumps({"crown_jewels": ["merger", "deal_code"]}), encoding="utf-8")
    catalog = load_catalog(str(cat))
    assert classify_field("deal_code", catalog) == "crown_jewels"
    assert classify_field("email", catalog) == PUBLIC   # default replaced, not merged


def test_broken_override_fails_safe_to_default(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("{ not json", encoding="utf-8")
    catalog = load_catalog(str(bad))
    assert classify_field("email", catalog) == "pii"   # falls back to shipped default



def test_registry_contributes_a_class_and_ranks_it_top():
    from nazelo.data_classes import load_catalog, register_data_class
    register_data_class("crit_test", ["zzq_unique"], most_sensitive=True)
    cat = load_catalog(path=None)
    names = [c for c, _ in cat]
    # a most_sensitive class ranks ahead of every core IT class
    assert names.index("crit_test") < names.index("pci")
    assert classify_field("zzq_unique_field") == "crit_test"


def test_value_detection_catches_classified_value_in_odd_field():
    from nazelo.data_classes import PUBLIC, classify_value
    assert classify_value("4111 1111 1111 1111") == "pci"     # valid Luhn
    assert classify_value("1234 5678 9012 3456") == PUBLIC    # fails Luhn -> no false positive
    assert classify_value("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc") == "secret"
    assert classify_value("mail me at a.b@c.io") == "pii"
    assert classify_value("hello world") == PUBLIC
    assert classify_value(42) == PUBLIC


def test_value_based_blocking_in_enforce():
    pol = HostPolicy(host="api", allowed_methods=("POST",),
                     blocked_data_classes=("pci", "secret"))
    d = enforce(_post(b'{"note":"paid 4111 1111 1111 1111"}'), pol)
    assert d.action is Action.BLOCK and "pci" in d.reason
    d2 = enforce(_post(b'{"x":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc"}'), pol)
    assert d2.action is Action.BLOCK and "secret" in d2.reason
    assert enforce(_post(b'{"quantity":3}'), pol).action is Action.ALLOW


class TestWhatTheCatalogueCanEverAnswer:
    """`known_classes` — the set a consumer checks a contract against.

    Without it, a caller reads `DEFAULT_DATA_CLASSES` and misses two things: a
    class contributed by an installed vertical, and a class that exists only as
    a value shape with no field-name pattern behind it.
    """

    def test_it_covers_the_core_classes(self):
        from nazelo.data_classes import known_classes

        assert {"pci", "phi", "secret", "pii"} <= known_classes()

    def test_it_includes_a_class_known_only_by_its_value_shape(self):
        """A field-name catalogue alone would not answer for it."""
        from nazelo.data_classes import _VALUE_MATCHERS, known_classes

        by_value = {cls for cls, _rx in _VALUE_MATCHERS}
        assert by_value <= known_classes()

    def test_public_is_in_it(self):
        """`classify_field` returns it for an unclassified name, so a caller
        comparing against this set must not treat it as unknown."""
        from nazelo.data_classes import known_classes

        assert "public" in known_classes()

    def test_a_registered_class_joins_it(self):
        """A vertical registers at import; a hard-coded list would miss it."""
        from nazelo import data_classes

        data_classes.register_data_class("aviation", ["tail_number", "icao24"])
        try:
            data_classes._CATALOG_CACHE = None
            assert "aviation" in data_classes.known_classes()
        finally:
            data_classes._REGISTERED.pop("aviation", None)
            data_classes._CATALOG_CACHE = None
