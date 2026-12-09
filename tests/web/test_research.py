"""The top-1,000 study page renders the published numbers, and only verified names."""

from __future__ import annotations

import html
import json

from pqcheckup.web.routes_pages import RESEARCH_TOP_SITES
from tests.web.conftest import Web

PATH = "/research/post-quantum-top-1000"


def _data() -> dict:
    return json.loads(RESEARCH_TOP_SITES.read_text(encoding="utf-8"))


def test_page_shows_the_published_numbers(web: Web) -> None:
    text = web.client.get(PATH).text
    n = _data()["n"]
    for key in ("primary_pq_pct", "side_door_pct", "primary_df_pct", "weakest_df_pct"):
        assert f"{n[key]}%" in text, key
    assert f"1 in {n['side_door_one_in']}" in text
    assert f"{n['side_door']} of {n['pq_with_tp']}" in text


def test_page_names_every_example_from_the_data(web: Web) -> None:
    text = html.unescape(web.client.get(PATH).text)
    d = _data()
    for row in d["ready"] + d["holdouts"]:
        assert row["host"] in text
    for row in d["side_examples"]:
        assert row["site"] in text
        for host in row["hosts"]:
            assert host in text
    for row in d["own_examples"]:
        assert row["site"] in text and row["host"] in text


def test_data_is_internally_consistent() -> None:
    d = _data()
    n = d["n"]
    assert n["primary_pq"] + n["classical"] + n["no_tls13"] == n["known"]
    assert n["side_door"] <= n["pq_with_tp"] <= n["primary_pq"]
    assert n["primary_df_pct"] <= n["weakest_df_pct"]
    assert all(t["state"] == "pq" for t in d["ready"])  # "the most common are all ready"
    assert all(t["state"] != "pq" for t in d["holdouts"])
    assert d["verified_named"] > 0 and d["verified_sample"] > 0


def test_page_is_linked_and_describes_itself(web: Web) -> None:
    assert f'href="{PATH}"' in web.client.get("/").text  # footer link
    text = web.client.get(PATH).text
    assert '<meta property="og:title"' in text
    assert f'<link rel="canonical" href="http://localhost:8080{PATH}">' in text
