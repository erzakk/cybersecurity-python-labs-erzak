"""Автоматична перевірка сценаріїв завдання 3 (необов’язкова частина)."""

import sqlite3
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from labs.lab03 import database, seed
from labs.lab03.main import app


@pytest.fixture
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    """Клієнт із чистою тимчасовою базою, заповненою з seed.json."""
    monkeypatch.setattr(database, "DATABASE_PATH", tmp_path / "test.sqlite3")
    assert seed.main() == 0
    with TestClient(app) as test_client:
        yield test_client


def count(client: TestClient) -> int:
    """Кількість записів (усі сторінки)."""
    return len(client.get("/records", params={"limit": 100}).json())


NEW = {
    "code": "V06-TEST",
    "title": "Навчальне спостереження",
    "category_id": 1,
    "value": 7,
    "status": "new",
}


def test_seed_twice(client: TestClient, capsys: pytest.CaptureFixture[str]) -> None:
    assert len(client.get("/categories").json()) == 3
    assert count(client) == 8
    assert seed.main() == 0
    assert "пропущено" in capsys.readouterr().out
    assert count(client) == 8


def test_service_routes(client: TestClient) -> None:
    assert client.get("/ping").json() == {"status": "ok"}
    body = client.get("/student").json()
    assert set(body) == {"student_name", "group_name", "variant_number"}
    cats = client.get("/categories")
    assert cats.status_code == 200
    assert [c["id"] for c in cats.json()] == [1, 2, 3]


def test_crud_cycle(client: TestClient) -> None:
    created = client.post("/records", json=NEW)
    assert created.status_code == 201
    body = created.json()
    assert body["category_name"] == "phishing"
    rid = body["id"]
    assert client.get(f"/records/{rid}").json() == body
    replaced = client.put(
        f"/records/{rid}", json={**NEW, "category_id": 2, "value": 0, "status": "done"}
    )
    assert replaced.status_code == 200
    assert replaced.json()["id"] == rid
    assert replaced.json()["category_name"] == "malicious_attachment"
    assert client.delete(f"/records/{rid}").status_code == 204
    assert client.get(f"/records/{rid}").status_code == 404


def test_filters_and_paging(client: TestClient) -> None:
    rows = client.get("/records", params={"category_id": 1}).json()
    assert [r["code"] for r in rows] == ["V06-01", "V06-04", "V06-07"]
    both = client.get("/records", params={"category_id": 1, "status": "done"}).json()
    assert [r["code"] for r in both] == ["V06-07"]
    assert [
        r["code"] for r in client.get("/records", params={"min_value": 15}).json()
    ] == ["V06-03", "V06-05", "V06-06"]
    page = client.get("/records", params={"limit": 3, "offset": 2}).json()
    assert [r["id"] for r in page] == [3, 4, 5]
    assert client.get("/records", params={"category_id": 99}).json() == []
    assert client.get("/records", params={"q": "пошти 0"}).status_code == 200
    assert client.get("/records", params={"q": "ПОШТИ"}).json() == []


@pytest.mark.parametrize(
    "patch",
    [
        {"value": -1},
        {"title": "   "},
        {"status": "closed"},
        {"value": 1.5},
        {"value": 4.0},
        {"value": True},
        {"value": 2**63},
        {"id": 5},
        {"category_id": 0},
    ],
)
def test_validation_422(client: TestClient, patch: dict) -> None:
    before = count(client)
    assert client.post("/records", json={**NEW, **patch}).status_code == 422
    assert count(client) == before


def test_bad_query_params(client: TestClient) -> None:
    assert client.get("/records", params={"limit": 0}).status_code == 422
    assert client.get("/records", params={"offset": -1}).status_code == 422
    assert client.get("/records/0").status_code == 422


def test_not_found(client: TestClient) -> None:
    assert client.get("/records/999").status_code == 404
    assert client.put("/records/999", json=NEW).status_code == 404
    assert client.delete("/records/999").status_code == 404
    assert client.post("/records", json={**NEW, "category_id": 99}).status_code == 404
    assert client.delete("/categories/99").status_code == 404


def test_conflicts(client: TestClient) -> None:
    assert client.post("/records", json={**NEW, "code": "V06-01"}).status_code == 409
    assert client.post("/categories", json={"name": "spam"}).status_code == 409
    assert client.put("/records/2", json={**NEW, "code": "V06-01"}).status_code == 409
    assert count(client) == 8


def test_delete_category(client: TestClient) -> None:
    assert client.delete("/categories/1").status_code == 409
    new_cat = client.post("/categories", json={"name": "ransomware"})
    assert new_cat.status_code == 201
    assert client.delete(f"/categories/{new_cat.json()['id']}").status_code == 204
    assert len(client.get("/categories").json()) == 3


def test_bulk_ok(client: TestClient) -> None:
    items = [{**NEW, "code": "V06-B1"}, {**NEW, "code": "V06-B2", "category_id": 3}]
    resp = client.post("/records/bulk", json=items)
    assert resp.status_code == 201
    assert [r["code"] for r in resp.json()] == ["V06-B1", "V06-B2"]
    assert count(client) == 10


def test_bulk_duplicate_in_db_rolls_back(client: TestClient) -> None:
    items = [
        {**NEW, "code": "V06-ROLLBACK"},
        {**NEW, "code": "V06-01", "category_id": 2},
    ]
    assert client.post("/records/bulk", json=items).status_code == 409
    assert count(client) == 8
    codes = [r["code"] for r in client.get("/records", params={"limit": 100}).json()]
    assert "V06-ROLLBACK" not in codes


def test_bulk_unknown_category_rolls_back(client: TestClient) -> None:
    items = [
        {**NEW, "code": "V06-ROLLBACK"},
        {**NEW, "code": "V06-X", "category_id": 99},
    ]
    assert client.post("/records/bulk", json=items).status_code == 404
    assert count(client) == 8


def test_bulk_duplicate_inside_batch_and_limits(client: TestClient) -> None:
    items = [{**NEW, "code": "V06-D1"}, {**NEW, "code": "V06-D1"}]
    assert client.post("/records/bulk", json=items).status_code == 409
    assert client.post("/records/bulk", json=[]).status_code == 422
    too_many = [{**NEW, "code": f"V06-N{i:03d}"} for i in range(101)]
    assert client.post("/records/bulk", json=too_many).status_code == 422
    assert count(client) == 8


def test_sql_injection_is_data(client: TestClient) -> None:
    resp = client.get("/records", params={"q": "' OR 1=1 --"})
    assert resp.status_code == 200
    assert resp.json() == []
    assert count(client) == 8


def test_persistence(client: TestClient) -> None:
    assert client.post("/records", json=NEW).status_code == 201
    with TestClient(app) as restarted:
        codes = [
            r["code"] for r in restarted.get("/records", params={"limit": 100}).json()
        ]
    assert "V06-TEST" in codes


def test_seed_rolls_back_on_bad_data(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    bad = tmp_path / "seed.json"
    bad.write_text('{"categories": [], "records": []}', encoding="utf-8")
    monkeypatch.setattr(database, "DATABASE_PATH", tmp_path / "t.sqlite3")
    monkeypatch.setattr(seed, "SEED_PATH", bad)
    assert seed.main() == 1
    assert "Помилка" in capsys.readouterr().out
    with sqlite3.connect(tmp_path / "t.sqlite3") as conn:
        assert conn.execute("SELECT COUNT(*) FROM categories").fetchone()[0] == 0
