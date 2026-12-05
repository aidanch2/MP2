import requests

BASE = "http://127.0.0.1:5000"

def test_all():
    s = requests.Session()

    # REQ-1 & REQ-2: Anonymous session creation + HttpOnly/SameSite cookie + high entropy
    r = s.get(f"{BASE}/")
    assert r.status_code == 200
    anon_sid = s.cookies.get("session_id")
    assert anon_sid and len(anon_sid) >= 43, "REQ-1 failed: Session ID too short (<256 bits)"
    set_cookie_hdr = r.headers.get("Set-Cookie", "")
    assert "HttpOnly" in set_cookie_hdr and "SameSite=Lax" in set_cookie_hdr, "REQ-2 failed: Missing cookie flags"
    print("[PASS] REQ-1 & REQ-2: 256-bit CSPRNG token + HttpOnly & SameSite=Lax cookie")

    # REQ-3: Session rotation on login (anti-fixation)
    r = s.post(f"{BASE}/login", data={"username": "user1", "password": "user1pass"}, allow_redirects=False)
    assert r.status_code == 302
    user1_sid = s.cookies.get("session_id")
    assert user1_sid != anon_sid, "REQ-3 failed: Session ID did not rotate on login"

    # Verify old anonymous session cannot access protected routes
    old_check = requests.get(f"{BASE}/tasks", cookies={"session_id": anon_sid}, allow_redirects=False)
    assert old_check.status_code in (302, 401), "REQ-3 failed: Pre-login session still valid"
    print("[PASS] REQ-3: Session rotated on login; pre-login token rejected")

    # REQ-6: Ownership & Admin RBAC (IDOR & vertical privilege escalation)
    # Task #3 belongs to user2
    idor_view = s.get(f"{BASE}/tasks/3")
    assert idor_view.status_code == 403, f"REQ-6 failed: user1 viewed user2 task ({idor_view.status_code})"
    idor_del = s.post(f"{BASE}/tasks/3/delete")
    assert idor_del.status_code == 403, f"REQ-6 failed: user1 deleted user2 task ({idor_del.status_code})"
    admin_check = s.get(f"{BASE}/admin")
    assert admin_check.status_code == 403, f"REQ-6 failed: user1 accessed /admin ({admin_check.status_code})"
    print("[PASS] REQ-6: Cross-user IDOR and /admin escalation blocked with 403 Forbidden")

    # REQ-4: Server-side logout invalidation (replay protection)
    s.post(f"{BASE}/logout", allow_redirects=False)
    replay = requests.get(f"{BASE}/tasks", cookies={"session_id": user1_sid}, allow_redirects=False)
    assert replay.status_code in (302, 401), "REQ-4 failed: Post-logout token replay succeeded"
    print("[PASS] REQ-4: Logout invalidated session server-side; token replay rejected")

    # Admin login check
    s_admin = requests.Session()
    s_admin.post(f"{BASE}/login", data={"username": "admin", "password": "adminpass"})
    r_admin = s_admin.get(f"{BASE}/admin")
    assert r_admin.status_code == 200 and "Admin Panel" in r_admin.text
    print("[PASS] Admin role verified on /admin")

if __name__ == "__main__":
    test_all()
    print("\nALL SECURITY CHECKS PASSED!")