from markupsafe import escape
from flask import Flask, request, g, make_response, redirect, url_for, abort, render_template_string
from werkzeug.security import check_password_hash
from db import init_db, get_db
from session_manager import (
    COOKIE_NAME,
    create_session,
    delete_session,
    get_active_session,
    set_session_cookie,
    require_auth,
    require_admin,
)

app = Flask(__name__)

BASE_HTML = """
<!doctype html>
<html>
<head>
  <title>SecureTask</title>
  <style>
    body { font-family: system-ui, sans-serif; max-width: 720px; margin: 2rem auto; padding: 0 1rem;
           background: {{ '#1e1e1e' if theme == 'dark' else '#ffffff' }};
           color: {{ '#f0f0f0' if theme == 'dark' else '#222222' }}; }
    nav { display: flex; gap: 1rem; margin-bottom: 1.5rem; padding-bottom: 0.75rem; border-bottom: 1px solid #888; }
    a { color: {{ '#6cb4ee' if theme == 'dark' else '#0056b3' }}; }
    .card { border: 1px solid #888; padding: 1rem; margin: 0.75rem 0; border-radius: 6px; }
    button { cursor: pointer; padding: 0.4rem 0.8rem; }
  </style>
</head>
<body>
  <nav>
    <a href="/">Home</a>
    {% if sess and sess.user_id %}
      <a href="/tasks">My Tasks</a>
      {% if sess.role == 'admin' %}<a href="/admin">Admin Panel</a>{% endif %}
      <form method="POST" action="/logout" style="display:inline;"><button type="submit">Logout ({{ sess.username }})</button></form>
    {% else %}
      <a href="/login">Login</a>
    {% endif %}
    <form method="POST" action="/theme" style="margin-left:auto;">
      <button type="submit">Theme: {{ theme }}</button>
    </form>
  </nav>
  {{ content | safe }}
</body>
</html>
"""

@app.before_request
def load_session():
    g.session = get_active_session()

@app.route("/")
def index():
    sess = g.session
    new_sid = None
    if not sess:
        new_sid = create_session(user_id=None, role="anonymous", theme="light")
        sess = {"user_id": None, "role": "anonymous", "theme": "light", "username": None}

    content = """
    <h1>SecureTask</h1>
    <p>Role: <strong>{}</strong></p>
    <p>Anonymous visitors can toggle dark/light theme (stored in a server-side session). Log in to manage private tasks.</p>
    """.format(sess["role"])

    resp = make_response(render_template_string(BASE_HTML, theme=sess["theme"], sess=sess, content=content))
    if new_sid:
        set_session_cookie(resp, new_sid)
    return resp

@app.route("/theme", methods=["POST"])
def toggle_theme():
    sess = g.session
    new_sid = None
    if not sess:
        new_sid = create_session(user_id=None, role="anonymous", theme="dark")
    else:
        next_theme = "dark" if sess["theme"] == "light" else "light"
        conn = get_db()
        conn.execute("UPDATE sessions SET theme = ? WHERE session_id = ?", (next_theme, sess["session_id"]))
        conn.commit()
        conn.close()

    resp = make_response(redirect(request.referrer or url_for("index")))
    if new_sid:
        set_session_cookie(resp, new_sid)
    return resp

@app.route("/login", methods=["GET", "POST"])
def login():
    theme = g.session["theme"] if g.session else "light"
    error = ""

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        conn = get_db()
        user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        conn.close()

        if user and check_password_hash(user["password_hash"], password):
            # REQ-3: Rotate session ID on login (delete old anonymous/pre-auth session)
            old_sid = request.cookies.get(COOKIE_NAME)
            if old_sid:
                delete_session(old_sid)

            new_sid = create_session(user_id=user["id"], role=user["role"], theme=theme)
            resp = make_response(redirect(url_for("tasks")))
            set_session_cookie(resp, new_sid)
            return resp
        error = "<p style='color:red;'>Invalid username or password.</p>"

    content = f"""
    <h2>Login</h2>
    {error}
    <form method="POST">
      <p><label>Username: <input name="username" required></label></p>
      <p><label>Password: <input name="password" type="password" required></label></p>
      <button type="submit">Sign In</button>
    </form>
    """
    return render_template_string(BASE_HTML, theme=theme, sess=g.session, content=content)

@app.route("/logout", methods=["POST"])
def logout():
    # REQ-4: Delete server-side session and expire cookie immediately
    sid = request.cookies.get(COOKIE_NAME)
    if sid:
        delete_session(sid)
    resp = make_response(redirect(url_for("index")))
    resp.delete_cookie(COOKIE_NAME, path="/")
    return resp

@app.route("/tasks", methods=["GET", "POST"])
@require_auth
def tasks():
    conn = get_db()
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        desc = request.form.get("description", "").strip()
        if title:
            conn.execute(
                "INSERT INTO tasks (owner_id, title, description) VALUES (?, ?, ?)",
                (g.session["user_id"], title, desc),
            )
            conn.commit()
        conn.close()
        return redirect(url_for("tasks"))

    rows = conn.execute(
        "SELECT * FROM tasks WHERE owner_id = ? ORDER BY id DESC",
        (g.session["user_id"],),
    ).fetchall()
    conn.close()

    items = "".join(
        f"""<div class="card">
              <strong><a href="/tasks/{r['id']}">{escape(r['title'])}</a></strong>
              <p>{escape(r['description'])}</p>
              <form method="POST" action="/tasks/{r['id']}/delete">
                <button type="submit">Delete</button>
              </form>
            </div>"""
        for r in rows
    )

    content = f"""
    <h2>My Private Tasks</h2>
    <form method="POST" class="card">
      <input name="title" placeholder="Task title" required>
      <input name="description" placeholder="Details">
      <button type="submit">Add Task</button>
    </form>
    {items or '<p>No tasks yet.</p>'}
    """
    return render_template_string(BASE_HTML, theme=g.session["theme"], sess=g.session, content=content)

@app.route("/tasks/<int:task_id>")
@require_auth
def view_task(task_id):
    conn = get_db()
    task = conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
    conn.close()
    if not task:
        abort(404)
    # REQ-6: Enforce strict ownership or admin role
    if task["owner_id"] != g.session["user_id"] and g.session["role"] != "admin":
        abort(403)

    content = f"<h2>{escape(task['title'])}</h2><p>{escape(task['description'])}</p><a href='/tasks'>Back</a>"
    return render_template_string(BASE_HTML, theme=g.session["theme"], sess=g.session, content=content)

@app.route("/tasks/<int:task_id>/delete", methods=["POST"])
@require_auth
def delete_task(task_id):
    conn = get_db()
    task = conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
    if not task:
        conn.close()
        abort(404)
    # REQ-6: Enforce strict ownership or admin role
    if task["owner_id"] != g.session["user_id"] and g.session["role"] != "admin":
        conn.close()
        abort(403)

    conn.execute("DELETE FROM tasks WHERE id = ?", (task_id,))
    conn.commit()
    conn.close()
    return redirect(url_for("tasks"))

@app.route("/admin")
@require_admin
def admin_panel():
    conn = get_db()
    all_tasks = conn.execute(
        "SELECT t.id, t.title, u.username FROM tasks t JOIN users u ON t.owner_id = u.id"
    ).fetchall()
    active_sessions = conn.execute(
        "SELECT s.session_id, s.role, u.username FROM sessions s LEFT JOIN users u ON s.user_id = u.id"
    ).fetchall()
    conn.close()

    task_rows = "".join(f"<li>#{t['id']} [{t['username']}]: {t['title']}</li>" for t in all_tasks)
    sess_rows = "".join(
        f"""<li>{s['username'] or 'anonymous'} ({s['role']}) — <code>{s['session_id'][:10]}...</code>
            <form method="POST" action="/admin/revoke/{s['session_id']}" style="display:inline;">
              <button type="submit">Revoke</button>
            </form></li>"""
        for s in active_sessions
    )

    content = f"""
    <h2>Admin Panel</h2>
    <h3>All User Tasks</h3><ul>{task_rows}</ul>
    <h3>Active Server-Side Sessions</h3><ul>{sess_rows}</ul>
    """
    return render_template_string(BASE_HTML, theme=g.session["theme"], sess=g.session, content=content)

@app.route("/admin/revoke/<target_sid>", methods=["POST"])
@require_admin
def revoke_session(target_sid):
    delete_session(target_sid)
    return redirect(url_for("admin_panel"))

if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000, debug=False)