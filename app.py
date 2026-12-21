import os
import secrets
import sqlite3
from contextlib import closing
from datetime import date
from functools import wraps

from flask import Flask, abort, flash, redirect, render_template, request, session, url_for
from markupsafe import Markup
from werkzeug.security import check_password_hash, generate_password_hash

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "db.sqlite")
MANAGER_CODE = "MANAGER2026"
TYPES = ["Wedding", "Birthday", "Conference", "Concert", "Other"]
STATUSES = ["Pending", "Quoted", "Approved", "Rejected"]
PER_PAGE = 5
EVENT_SQL = """SELECT e.*, u.name AS guest,
    COALESCE((SELECT SUM(qty * price) FROM costs WHERE event_id = e.id), 0) AS total
    FROM events e JOIN users u ON u.id = e.guest_id
    WHERE (? IS NULL OR e.guest_id = ?)"""

app = Flask(__name__)
app.secret_key = secrets.token_hex(16)


def query(sql, args=()):
    with closing(sqlite3.connect(DB_PATH)) as conn, conn:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn.execute(sql, args).fetchall()


def init_db():
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)
    query("""CREATE TABLE users (id INTEGER PRIMARY KEY, role TEXT, username TEXT UNIQUE,
             name TEXT, email TEXT, phone TEXT, password TEXT)""")
    query("""CREATE TABLE events (id INTEGER PRIMARY KEY,
             guest_id INTEGER REFERENCES users(id), name TEXT, type TEXT, date TEXT,
             venue TEXT, people INTEGER, budget REAL DEFAULT 0,
             status TEXT DEFAULT 'Pending')""")
    query("""CREATE TABLE costs (id INTEGER PRIMARY KEY,
             event_id INTEGER REFERENCES events(id) ON DELETE CASCADE,
             item TEXT, qty INTEGER, price REAL)""")


def guest_id():
    return session["user_id"] if session["role"] == "guest" else None


def all_events():
    return query(EVENT_SQL + " ORDER BY e.date", (guest_id(), guest_id()))


def get_event(event_id):
    rows = query(EVENT_SQL + " AND e.id = ?", (guest_id(), guest_id(), event_id))
    return rows[0] if rows else abort(404)


def refresh_status(event_id):
    query("""UPDATE events SET status = CASE WHEN EXISTS
             (SELECT 1 FROM costs WHERE event_id = ?) THEN 'Quoted' ELSE 'Pending' END
             WHERE id = ?""", (event_id, event_id))


def number(name, kind=float, low=0, high=10**9):
    value = request.form.get(name, type=kind)
    return value if value is not None and low <= value <= high else None


def listing(template):
    q = request.args.get("q", "").strip()
    status = request.args.get("status", "")
    sql = EVENT_SQL + " AND (e.name || ' ' || e.venue || ' ' || u.name) LIKE ?"
    args = [guest_id(), guest_id(), f"%{q}%"]
    if status in STATUSES:
        sql += " AND e.status = ?"
        args.append(status)
    count = query(f"SELECT COUNT(*) FROM ({sql})", args)[0][0]
    pages = max(1, (count + PER_PAGE - 1) // PER_PAGE)
    page = min(max(1, request.args.get("page", 1, type=int)), pages)
    events = query(sql + " ORDER BY e.date LIMIT ? OFFSET ?",
                   args + [PER_PAGE, (page - 1) * PER_PAGE])
    return render_template(template, events=events, q=q, status=status,
                           page=page, pages=pages, statuses=STATUSES)


def login_required(role=None):
    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            if "user_id" not in session:
                flash("Please log in first.", "warning")
                return redirect(url_for("home"))
            if role and session["role"] != role:
                abort(403)
            return view(*args, **kwargs)
        return wrapper
    return decorator


@app.before_request
def csrf_protect():
    if request.method == "POST":
        token = session.get("csrf")
        if not token or request.form.get("csrf") != token:
            abort(400, "Form expired. Reload the page and try again.")


@app.context_processor
def helpers():
    token = session.setdefault("csrf", secrets.token_hex(16))
    return {"csrf_field": Markup(f'<input type="hidden" name="csrf" value="{token}">')}


@app.template_filter("money")
def money(value):
    return f"₹{value:,.2f}"


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/about")
def about():
    return render_template("about.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        f = {k: v.strip() for k, v in request.form.items()}
        role, password = f.get("role"), request.form.get("password", "")
        if role not in ("guest", "manager"):
            flash("Choose guest or manager.", "danger")
        elif role == "manager" and f.get("code") != MANAGER_CODE:
            flash("Wrong manager access code.", "danger")
        elif not all(f.get(k) for k in ("username", "name", "email", "phone")) or len(password) < 8:
            flash("Fill in all fields. Password needs 8 or more characters.", "danger")
        else:
            try:
                query("""INSERT INTO users (role, username, name, email, phone, password)
                         VALUES (?, ?, ?, ?, ?, ?)""",
                      (role, f["username"].lower(), f["name"], f["email"],
                       f["phone"], generate_password_hash(password)))
                flash("Registered. You can now log in.", "success")
                return redirect(url_for("login", role=role))
            except sqlite3.IntegrityError:
                flash("That username is taken.", "danger")
    return render_template("manager_guest_registration.html")


@app.route("/login/<any(guest, manager):role>", methods=["GET", "POST"])
def login(role):
    if request.method == "POST":
        rows = query("SELECT * FROM users WHERE username = ? AND role = ?",
                     (request.form.get("username", "").strip().lower(), role))
        if rows and check_password_hash(rows[0]["password"], request.form.get("password", "")):
            session.clear()
            session.update(user_id=rows[0]["id"], role=role, name=rows[0]["name"])
            return redirect(url_for("dashboard"))
        flash("Incorrect username or password.", "danger")
    return render_template(f"{role}_login.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("You have logged out.", "success")
    return redirect(url_for("home"))


@app.route("/dashboard")
@login_required()
def dashboard():
    events = all_events()
    by_status = {s: sum(e["status"] == s for e in events) for s in STATUSES}
    by_type = {t: sum(e["type"] == t for e in events) for t in TYPES}
    return render_template(
        "dashboard.html", by_status=by_status, by_type=by_type,
        names=[e["name"] for e in events], budgets=[e["budget"] for e in events],
        totals=[e["total"] for e in events],
        approved=sum(e["total"] for e in events if e["status"] == "Approved"))


@app.route("/profile", methods=["GET", "POST"])
@login_required()
def profile():
    user = query("SELECT * FROM users WHERE id = ?", (session["user_id"],))[0]
    if request.method == "POST":
        name, email, phone = (request.form.get(k, "").strip() for k in ("name", "email", "phone"))
        if not (name and email and phone):
            flash("All fields are required.", "danger")
        elif not check_password_hash(user["password"], request.form.get("password", "")):
            flash("Current password is incorrect.", "danger")
        else:
            query("UPDATE users SET name=?, email=?, phone=? WHERE id=?",
                  (name, email, phone, user["id"]))
            session["name"] = name
            flash("Profile updated.", "success")
            return redirect(url_for("profile"))
    return render_template("profile.html", user=user)


@app.route("/events")
@login_required()
def view_event():
    return listing("view_event.html")


@app.route("/events/new", methods=["GET", "POST"])
@app.route("/events/<int:event_id>/edit", methods=["GET", "POST"])
@login_required("guest")
def add_event(event_id=None):
    event = get_event(event_id) if event_id else None
    if request.method == "POST":
        name, kind, day, venue = (request.form.get(k, "").strip()
                                  for k in ("name", "type", "date", "venue"))
        people = number("people", int, 1, 100000)
        try:
            valid_date = date.fromisoformat(day) >= date.today()
        except ValueError:
            valid_date = False
        if not (name and venue and kind in TYPES and people and valid_date):
            flash("Fill in every field and choose today or a later date.", "danger")
        else:
            values = (name, kind, day, venue, people)
            if event:
                query("UPDATE events SET name=?, type=?, date=?, venue=?, people=? WHERE id=?",
                      values + (event_id,))
                refresh_status(event_id)
            else:
                query("""INSERT INTO events (name, type, date, venue, people, guest_id)
                         VALUES (?, ?, ?, ?, ?, ?)""", values + (session["user_id"],))
            flash("Event saved.", "success")
            return redirect(url_for("view_event"))
    data = request.form if request.method == "POST" else (event or {})
    return render_template("add_event.html", event=event, data=data, types=TYPES)


@app.route("/events/<int:event_id>/delete", methods=["POST"])
@login_required("guest")
def delete_event(event_id):
    get_event(event_id)
    query("DELETE FROM events WHERE id = ?", (event_id,))
    flash("Event deleted.", "success")
    return redirect(url_for("view_event"))


@app.route("/budget", methods=["GET", "POST"])
@login_required("guest")
def add_budget():
    if request.method == "POST":
        event = get_event(request.form.get("event_id", type=int))
        budget = number("budget")
        if budget is None:
            flash("Enter a valid budget.", "danger")
        else:
            query("UPDATE events SET budget = ? WHERE id = ?", (budget, event["id"]))
            flash("Budget saved.", "success")
            return redirect(url_for("view_budgets"))
    return render_template("add_budget.html", events=all_events())


@app.route("/budgets")
@login_required()
def view_budgets():
    return listing("view_budgets.html")


@app.route("/budgets/<int:event_id>/decide", methods=["POST"])
@login_required("guest")
def decide(event_id):
    event = get_event(event_id)
    choice = request.form.get("choice")
    if (event["status"] != "Quoted" or choice not in ("Approved", "Rejected")
            or request.form.get("total") != f"{event['total']:.2f}"):
        flash("The cost has changed. Review it again.", "warning")
    else:
        query("UPDATE events SET status = ? WHERE id = ?", (choice, event_id))
        flash(f"Final cost {choice.lower()}.", "success")
    return redirect(url_for("view_budgets"))


@app.route("/costs", methods=["GET", "POST"])
@login_required("manager")
def cost_management():
    event_id = request.values.get("event_id", type=int)
    event = get_event(event_id) if event_id else None
    if request.method == "POST" and event:
        action = request.form.get("action")
        cost_id = request.form.get("cost_id", type=int)
        item = request.form.get("item", "").strip()
        qty, price = number("qty", int, 1, 100000), number("price")
        if action == "delete":
            query("DELETE FROM costs WHERE id = ? AND event_id = ?", (cost_id, event_id))
        elif not item or qty is None or price is None:
            flash("Enter an item, quantity and price.", "danger")
            return redirect(url_for("cost_management", event_id=event_id))
        elif action == "update":
            query("UPDATE costs SET item=?, qty=?, price=? WHERE id=? AND event_id=?",
                  (item, qty, price, cost_id, event_id))
        else:
            query("INSERT INTO costs (event_id, item, qty, price) VALUES (?, ?, ?, ?)",
                  (event_id, item, qty, price))
        refresh_status(event_id)
        flash("Costs updated.", "success")
        return redirect(url_for("cost_management", event_id=event_id))
    costs = query("SELECT * FROM costs WHERE event_id = ?", (event_id,))
    return render_template("cost_management.html", events=all_events(),
                           event=event, costs=costs)


@app.route("/chatbot")
@login_required()
def chatbot():
    questions = {"status": "What is the status?", "cost": "What is the final cost?",
                 "budget": "What is the budget?", "schedule": "When and where is it?",
                 "balance": "Is the cost within budget?"}
    asked = request.args.get("question")
    event_id = request.args.get("event_id", type=int)
    answer = None
    if asked in questions and event_id:
        e = get_event(event_id)
        difference = e["budget"] - e["total"]
        answer = {
            "status": f"{e['name']} is {e['status']}.",
            "cost": f"The final cost is {money(e['total'])}.",
            "budget": f"The budget is {money(e['budget'])}.",
            "schedule": f"{e['date']} at {e['venue']}, for {e['people']} people.",
            "balance": (f"Within budget, with {money(difference)} to spare." if difference >= 0
                        else f"Over budget by {money(-difference)}."),
        }[asked]
        if asked in ("cost", "balance") and e["status"] == "Pending":
            answer = "The manager has not added any costs yet."
    return render_template("chatbot.html", events=all_events(), questions=questions,
                           asked=asked, event_id=event_id, answer=answer)


init_db()

if __name__ == "__main__":
    app.run(debug=True, use_reloader=False)