"""Audit log filters for the log page: hide sign-ins, by user, by action, and the user list."""


def test_audit_filters(admin, make_user):
    analyst = make_user("analyst", "jana")
    assert analyst.patch("/api/l3/AO-CRE-01", json={"comments": "checked"}).status_code == 200

    everything = admin.get("/api/audit?limit=1000").json()
    assert any(e["action"] == "login" for e in everything)

    changes = admin.get("/api/audit?hide_logins=true&limit=1000").json()
    assert changes and all(e["action"] != "login" for e in changes)

    janas = admin.get("/api/audit?username=jana&hide_logins=true").json()
    assert janas and all(e["username"] == "jana" for e in janas)
    assert any(e["entity"] == "l3" and e["entity_key"] == "AO-CRE-01" for e in janas)

    updates = admin.get("/api/audit?action=update").json()
    assert updates and all(e["action"] == "update" for e in updates)

    users = admin.get("/api/audit/users").json()
    assert "jana" in users and "admin" in users
    assert analyst.get("/api/audit/users").status_code == 403
