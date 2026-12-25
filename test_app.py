import re

from app import app


def token(client):
    return re.search(r'name="csrf" value="(\w+)"', client.get("/").get_data(as_text=True)).group(1)


def login(client):
    client.post("/login", data={"name": "ali", "password": "demo1234", "csrf": token(client)})


def test_login_and_own_policy():
    c = app.test_client()
    login(c)
    assert "Kasko" in c.get("/").get_data(as_text=True)


def test_cannot_use_other_users_policy():
    c = app.test_client()
    login(c)
    assert c.post("/claim/2", data={"text": "x", "csrf": token(c)}).status_code == 403


def test_health():
    r = app.test_client().get("/health")
    assert r.status_code == 200
    assert r.get_json() == {"status": "ok"}
