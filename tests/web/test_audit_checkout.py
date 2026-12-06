"""Optional audit payment link (PQCHECKUP_AUDIT_CHECKOUT_URL), e.g. a hosted checkout page."""

from __future__ import annotations

import pytest

from pqcheckup.web.config import ConfigError, Settings

CHECKOUT = "https://checkout.example/pay/audit"


def test_thanks_page_has_no_payment_link_by_default(make_web) -> None:  # type: ignore[no-untyped-def]
    html = make_web().client.get("/audit/thanks").text
    assert "Book and pay for the audit" not in html


def test_thanks_page_shows_payment_link_when_set(make_web) -> None:  # type: ignore[no-untyped-def]
    html = make_web(audit_checkout_url=CHECKOUT).client.get("/audit/thanks").text
    assert f'href="{CHECKOUT}"' in html
    assert "Book and pay for the audit" in html


def test_env_var_is_read() -> None:
    s = Settings.from_env({"PQCHECKUP_AUDIT_CHECKOUT_URL": f"  {CHECKOUT} "})
    assert s.audit_checkout_url == CHECKOUT
    assert Settings.from_env({}).audit_checkout_url == ""


@pytest.mark.parametrize(
    "bad",
    [
        "http://checkout.example/x",
        "javascript:alert(1)",
        "https://",
        "https://a.example/x y",
        "/checkout",
    ],
)
def test_rejects_non_https_links(bad: str) -> None:
    with pytest.raises(ConfigError, match="AUDIT_CHECKOUT_URL"):
        Settings.from_env({"PQCHECKUP_AUDIT_CHECKOUT_URL": bad})
