from __future__ import annotations

import os
import sqlite3
from datetime import date, datetime
from functools import wraps
from pathlib import Path

from flask import Flask, abort, flash, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "instance" / "emp.sqlite3"

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("EMP_SECRET_KEY", "change-this-local-secret")


def db():
    if "db" not in g:
        DB_PATH.parent.mkdir(exist_ok=True)
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(_error=None):
    connection = g.pop("db", None)
    if connection:
        connection.close()


def init_db():
    schema = """
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, email TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('admin','examiner','student')),
      department TEXT, phone TEXT, status TEXT NOT NULL DEFAULT 'active', created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS courses (
      id INTEGER PRIMARY KEY AUTOINCREMENT, code TEXT NOT NULL UNIQUE, name TEXT NOT NULL,
      description TEXT, status TEXT NOT NULL DEFAULT 'active'
    );
    CREATE TABLE IF NOT EXISTS examinations (
      id INTEGER PRIMARY KEY AUTOINCREMENT, course_id INTEGER NOT NULL REFERENCES courses(id),
      name TEXT NOT NULL, exam_type TEXT NOT NULL, duration INTEGER NOT NULL, max_marks REAL NOT NULL,
      slot_start TEXT NOT NULL, slot_end TEXT NOT NULL, booking_start TEXT NOT NULL, booking_end TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'draft'
    );
    CREATE TABLE IF NOT EXISTS examiner_assignments (
      examination_id INTEGER NOT NULL REFERENCES examinations(id) ON DELETE CASCADE,
      examiner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      PRIMARY KEY(examination_id, examiner_id)
    );
    CREATE TABLE IF NOT EXISTS rubrics (
      id INTEGER PRIMARY KEY AUTOINCREMENT, examination_id INTEGER NOT NULL REFERENCES examinations(id) ON DELETE CASCADE,
      criterion TEXT NOT NULL, max_marks REAL NOT NULL, weightage REAL NOT NULL DEFAULT 1, description TEXT
    );
    CREATE TABLE IF NOT EXISTS slots (
      id INTEGER PRIMARY KEY AUTOINCREMENT, examination_id INTEGER NOT NULL REFERENCES examinations(id) ON DELETE CASCADE,
      examiner_id INTEGER NOT NULL REFERENCES users(id), slot_date TEXT NOT NULL, start_time TEXT NOT NULL,
      end_time TEXT NOT NULL, capacity INTEGER NOT NULL CHECK(capacity > 0), status TEXT NOT NULL DEFAULT 'available'
    );
    CREATE TABLE IF NOT EXISTS bookings (
      id INTEGER PRIMARY KEY AUTOINCREMENT, student_id INTEGER NOT NULL REFERENCES users(id), slot_id INTEGER NOT NULL REFERENCES slots(id),
      booked_at TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'booked', UNIQUE(student_id, slot_id)
    );
    CREATE TABLE IF NOT EXISTS evaluations (
      id INTEGER PRIMARY KEY AUTOINCREMENT, booking_id INTEGER NOT NULL UNIQUE REFERENCES bookings(id), examiner_id INTEGER NOT NULL REFERENCES users(id),
      marks REAL NOT NULL, remarks TEXT, published INTEGER NOT NULL DEFAULT 0, evaluated_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS evaluation_scores (
      id INTEGER PRIMARY KEY AUTOINCREMENT, evaluation_id INTEGER NOT NULL REFERENCES evaluations(id) ON DELETE CASCADE,
      rubric_id INTEGER NOT NULL REFERENCES rubrics(id) ON DELETE CASCADE, marks REAL NOT NULL,
      UNIQUE(evaluation_id, rubric_id)
    );
    """
    connection = db()
    connection.executescript(schema)
    admin = connection.execute("SELECT id FROM users WHERE role='admin'").fetchone()
    if not admin:
        connection.execute("INSERT INTO users(name,email,password_hash,role,department,status,created_at) VALUES(?,?,?,?,?,?,?)",
            ("Portal Administrator", "admin@emp.local", generate_password_hash("admin123"), "admin", "Examinations", "active", datetime.now().isoformat()))
    connection.commit()


@app.before_request
def load_user():
    g.user = None
    if session.get("user_id"):
        g.user = db().execute("SELECT * FROM users WHERE id=?", (session["user_id"],)).fetchone()


@app.context_processor
def helpers():
    return {"today": date.today().isoformat()}


def login_required(*roles):
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if not g.user:
                flash("Please sign in to continue.", "warning")
                return redirect(url_for("login"))
            if roles and g.user["role"] not in roles:
                abort(403)
            if g.user["status"] != "active":
                flash("Your account is awaiting approval or has been deactivated.", "warning")
                return redirect(url_for("logout"))
            return view(*args, **kwargs)
        return wrapped
    return decorator


def exam_open(exam, stage):
    now = date.today().isoformat()
    exam_status = exam["exam_status"] if "exam_status" in exam.keys() else exam["status"]
    # Admin status controls slot creation, allowing examiners to prepare future slots in advance.
    if stage == "slots": 
        return exam_status == "slot_creation"
    return exam["booking_start"] <= now <= exam["booking_end"] and exam_status == "booking_open"


@app.route("/")
def index():
    if g.user: 
        return redirect(url_for("dashboard"))
    return render_template("index.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    selected_role = request.args.get("role", "student")
    if request.method == "POST":
        name = request.form["name"].strip()
        email = request.form["email"].strip().lower()
        password = request.form["password"]
        role = request.form.get("role", selected_role)
        selected_role = role
        
        if role not in ("student", "examiner") or not name or not email or len(password) < 6:
            flash("Supply a name, email, valid role, and a password of at least 6 characters.", "danger")
        else:
            try:
                # Both self-registered roles require Admin approval before access.
                status = "pending"
                db().execute("INSERT INTO users(name,email,password_hash,role,department,phone,status,created_at) VALUES(?,?,?,?,?,?,?,?)",
                    (name, email, generate_password_hash(password), role, request.form.get("department"), request.form.get("phone"), status, datetime.now().isoformat()))
                db().commit()
                flash("Registration submitted. An administrator must approve your account before you can sign in.", "success")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError: 
                flash("That email is already registered.", "danger")
                
    return render_template("auth.html", mode="register", selected_role=selected_role)


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        user = db().execute("SELECT * FROM users WHERE email=?", (request.form["email"].strip().lower(),)).fetchone()
        if user and check_password_hash(user["password_hash"], request.form["password"]):
            if user["status"] != "active":
                flash("This account is pending approval or inactive.", "warning")
            else:
                session.clear()
                session["user_id"] = user["id"]
                return redirect(url_for("dashboard"))
        else: 
            flash("Invalid email or password.", "danger")
    return render_template("auth.html", mode="login")


@app.route("/logout")
def logout():
    session.clear()
    flash("You have been signed out.", "info")
    return redirect(url_for("index"))


@app.route("/dashboard")
@login_required("admin", "examiner", "student")
def dashboard():
    c = db()
    if g.user["role"] == "admin":
        counts = {k: c.execute(q).fetchone()[0] for k,q in {
            "Courses": "SELECT count(*) FROM courses", 
            "Examinations": "SELECT count(*) FROM examinations", 
            "Examiners": "SELECT count(*) FROM users WHERE role='examiner' AND status='active'", 
            "Students": "SELECT count(*) FROM users WHERE role='student' AND status='active'", 
            "Slots": "SELECT count(*) FROM slots", 
            "Bookings": "SELECT count(*) FROM bookings"
        }.items()}
        pending = c.execute("SELECT * FROM users WHERE role IN ('examiner','student') AND status='pending' ORDER BY role,name").fetchall()
        return render_template("dashboard.html", counts=counts, pending=pending)
        
    if g.user["role"] == "examiner":
        assigned = c.execute("SELECT e.*,co.code FROM examinations e JOIN courses co ON co.id=e.course_id JOIN examiner_assignments a ON a.examination_id=e.id WHERE a.examiner_id=?", (g.user["id"],)).fetchall()
        slots = c.execute("SELECT count(*) FROM slots WHERE examiner_id=?", (g.user["id"],)).fetchone()[0]
        booked_students = c.execute("SELECT count(*) FROM bookings b JOIN slots s ON s.id=b.slot_id WHERE s.examiner_id=? AND b.status='booked'", (g.user["id"],)).fetchone()[0]
        pending = c.execute("SELECT count(*) FROM bookings b JOIN slots s ON s.id=b.slot_id LEFT JOIN evaluations v ON v.booking_id=b.id WHERE s.examiner_id=? AND b.status='booked' AND v.id IS NULL", (g.user["id"],)).fetchone()[0]
        return render_template("dashboard.html", assigned=assigned, slots=slots, booked_students=booked_students, pending_evaluations=pending)
        
    available = c.execute("SELECT e.*,co.code FROM examinations e JOIN courses co ON co.id=e.course_id WHERE e.status='booking_open'").fetchall()
    bookings = c.execute("SELECT b.*,e.name,s.slot_date,s.start_time FROM bookings b JOIN slots s ON s.id=b.slot_id JOIN examinations e ON e.id=s.examination_id WHERE b.student_id=? AND b.status='booked' ORDER BY s.slot_date", (g.user["id"],)).fetchall()
    history = c.execute("SELECT b.*,e.name,s.slot_date,s.start_time FROM bookings b JOIN slots s ON s.id=b.slot_id JOIN examinations e ON e.id=s.examination_id WHERE b.student_id=? AND b.status!='booked' ORDER BY s.slot_date DESC", (g.user["id"],)).fetchall()
    results = c.execute("SELECT v.*,e.name FROM evaluations v JOIN bookings b ON b.id=v.booking_id JOIN slots s ON s.id=b.slot_id JOIN examinations e ON e.id=s.examination_id WHERE b.student_id=? AND v.published=1", (g.user["id"],)).fetchall()
    available_slots = c.execute("SELECT count(*) FROM slots s JOIN examinations e ON e.id=s.examination_id WHERE e.status='booking_open' AND s.status='available'").fetchone()[0]
    return render_template("dashboard.html", available=available, available_slots=available_slots, bookings=bookings, history=history, results=results)


@app.route("/admin/users/<int:user_id>/<action>", methods=["POST"])
@login_required("admin")
def manage_user(user_id, action):
    status = {"approve":"active", "activate":"active", "deactivate":"inactive"}.get(action)
    if not status: 
        abort(404)
    db().execute("UPDATE users SET status=? WHERE id=? AND role!='admin'", (status,user_id))
    db().commit()
    flash("User status updated.", "success")
    return redirect(request.referrer or url_for("dashboard"))


@app.route("/admin/users/<int:user_id>/delete", methods=["POST"])
@login_required("admin")
def delete_user(user_id):
    c = db()
    user = c.execute("SELECT id,role,status FROM users WHERE id=? AND role!='admin'", (user_id,)).fetchone()
    if not user:
        abort(404)
    if user["status"] == "active":
        flash("Active accounts must be deactivated before they can be permanently deleted.", "warning")
        return redirect(request.referrer or url_for("admin_approvals"))
    try:
        c.execute("BEGIN")
        if user["role"] == "examiner":
            c.execute("DELETE FROM evaluation_scores WHERE evaluation_id IN (SELECT id FROM evaluations WHERE examiner_id=? OR booking_id IN (SELECT b.id FROM bookings b JOIN slots s ON s.id=b.slot_id WHERE s.examiner_id=?))", (user_id, user_id))
            c.execute("DELETE FROM evaluations WHERE examiner_id=? OR booking_id IN (SELECT b.id FROM bookings b JOIN slots s ON s.id=b.slot_id WHERE s.examiner_id=?)", (user_id, user_id))
            c.execute("DELETE FROM bookings WHERE slot_id IN (SELECT id FROM slots WHERE examiner_id=?)", (user_id,))
            c.execute("DELETE FROM slots WHERE examiner_id=?", (user_id,))
            c.execute("DELETE FROM examiner_assignments WHERE examiner_id=?", (user_id,))
        else:
            c.execute("DELETE FROM evaluation_scores WHERE evaluation_id IN (SELECT id FROM evaluations WHERE booking_id IN (SELECT id FROM bookings WHERE student_id=?))", (user_id,))
            c.execute("DELETE FROM evaluations WHERE booking_id IN (SELECT id FROM bookings WHERE student_id=?)", (user_id,))
            c.execute("DELETE FROM bookings WHERE student_id=?", (user_id,))
            
        c.execute("DELETE FROM users WHERE id=?", (user_id,))
        c.commit()
        flash("Account and all related records were permanently deleted.", "success")
    except Exception:
        c.rollback()
        raise
    return redirect(request.referrer or url_for("admin_approvals"))


@app.route("/courses", methods=["GET", "POST"])
@login_required("admin")
def courses():
    if request.method == "POST":
        try:
            db().execute("INSERT INTO courses(code,name,description,status) VALUES(?,?,?,?)", 
                         (request.form["code"].upper(),request.form["name"],request.form.get("description"),request.form.get("status","active")))
            db().commit()
            flash("Course created.", "success")
        except sqlite3.IntegrityError: 
            flash("Course code already exists.", "danger")
    return render_template("courses.html", courses=db().execute("SELECT * FROM courses ORDER BY code").fetchall())


@app.route("/courses/<int:course_id>/edit", methods=["POST"])
@login_required("admin")
def edit_course(course_id):
    try:
        db().execute("UPDATE courses SET code=?,name=?,description=?,status=? WHERE id=?", 
                     (request.form["code"].upper(), request.form["name"], request.form.get("description"), request.form.get("status", "active"), course_id))
        db().commit()
        flash("Course updated.", "success")
    except sqlite3.IntegrityError: 
        flash("Course code already exists.", "danger")
    return redirect(url_for("courses"))


@app.route("/courses/<int:course_id>/delete", methods=["POST"])
@login_required("admin")
def delete_course(course_id):
    try:
        db().execute("DELETE FROM courses WHERE id=?", (course_id,))
        db().commit()
        flash("Course removed.", "info")
    except sqlite3.IntegrityError: 
        flash("A course with examinations cannot be removed; deactivate it instead.", "warning")
    return redirect(url_for("courses"))


@app.route("/examinations", methods=["GET", "POST"])
@login_required("admin")
def examinations():
    c = db()
    if request.method == "POST":
        course = c.execute("SELECT name FROM courses WHERE id=?", (request.form["course_id"],)).fetchone()
        exam_name = request.form.get("name", "").strip() or (f"{course['name']} Exam" if course else "Examination")
        status = request.form["status"]
        
        if status == "booking_open":
            # An examination cannot open student booking before slots exist.
            status = "slot_creation"
            flash("Create the examination in Open examiner slot creation first. Student booking will open after slots are added.", "warning")
            
        fields = (request.form["course_id"], exam_name, request.form["exam_type"], request.form["duration"], 
                  request.form["max_marks"], request.form["slot_start"], request.form["slot_end"], 
                  request.form["booking_start"], request.form["booking_end"], status)
        c.execute("INSERT INTO examinations(course_id,name,exam_type,duration,max_marks,slot_start,slot_end,booking_start,booking_end,status) VALUES(?,?,?,?,?,?,?,?,?,?)", fields)
        c.commit()
        flash("Examination created.","success")
        
    exams = c.execute("SELECT e.*,co.code,a.examiner_id assigned_examiner_id,u.name assigned_examiner FROM examinations e JOIN courses co ON co.id=e.course_id LEFT JOIN examiner_assignments a ON a.examination_id=e.id LEFT JOIN users u ON u.id=a.examiner_id ORDER BY e.id DESC").fetchall()
    return render_template("examinations.html", exams=exams, courses=c.execute("SELECT * FROM courses WHERE status='active'").fetchall(), examiners=c.execute("SELECT * FROM users WHERE role='examiner' AND status='active'").fetchall())


@app.route("/examinations/<int:exam_id>/edit", methods=["POST"])
@login_required("admin")
def edit_examination(exam_id):
    c = db()
    status = request.form.get("status", "draft")
    slot_count = c.execute("SELECT count(*) FROM slots WHERE examination_id=?", (exam_id,)).fetchone()[0]
    
    if status == "booking_open" and slot_count == 0:
        status = "slot_creation"
        flash("Student booking cannot open until at least one examiner slot has been created. The examination remains in Open examiner slot creation.", "warning")
        
    c.execute("UPDATE examinations SET course_id=?,name=?,exam_type=?,duration=?,max_marks=?,slot_start=?,slot_end=?,booking_start=?,booking_end=?,status=? WHERE id=?", 
              (request.form["course_id"], request.form["name"], request.form["exam_type"], request.form["duration"], request.form["max_marks"], request.form["slot_start"], request.form["slot_end"], request.form["booking_start"], request.form["booking_end"], status, exam_id))
              
    if request.form.get("examiner_id"):
        c.execute("DELETE FROM examiner_assignments WHERE examination_id=?", (exam_id,))
        c.execute("INSERT INTO examiner_assignments(examination_id,examiner_id) VALUES(?,?)", (exam_id, request.form["examiner_id"]))
        
    c.commit()
    flash("All examination changes saved.", "success")
    return redirect(url_for("examinations"))


@app.route("/examinations/<int:exam_id>/delete", methods=["POST"])
@login_required("admin")
def delete_examination(exam_id):
    db().execute("DELETE FROM examinations WHERE id=?", (exam_id,))
    db().commit()
    flash("Examination removed.", "info")
    return redirect(url_for("examinations"))


@app.route("/examinations/<int:exam_id>/status", methods=["POST"])
@login_required("admin")
def exam_status(exam_id):
    status = request.form["status"]
    if status in ("draft","slot_creation","booking_open","closed","completed"):
        c = db()
        slot_count = c.execute("SELECT count(*) FROM slots WHERE examination_id=?", (exam_id,)).fetchone()[0]
        if status == "booking_open" and slot_count == 0:
            status = "slot_creation"
            flash("Student booking cannot open until at least one examiner slot has been created. The examination remains in Open examiner slot creation.", "warning")
        else:
            flash("Examination state updated.", "success")
        c.execute("UPDATE examinations SET status=? WHERE id=?",(status,exam_id))
        c.commit()
    return redirect(url_for("examinations"))


@app.route("/examinations/<int:exam_id>/assign", methods=["POST"])
@login_required("admin")
def assign_examiner(exam_id):
    c = db()
    c.execute("DELETE FROM examiner_assignments WHERE examination_id=?", (exam_id,))
    c.execute("INSERT INTO examiner_assignments(examination_id,examiner_id) VALUES(?,?)", (exam_id, request.form["examiner_id"]))
    c.commit()
    flash("Examiner assignment updated.","success")
    return redirect(url_for("examinations"))


@app.route("/examinations/<int:exam_id>/rubrics", methods=["GET", "POST"])
@login_required("admin")
def rubrics(exam_id):
    c = db()
    exam = c.execute("SELECT * FROM examinations WHERE id=?",(exam_id,)).fetchone()
    if not exam: 
        abort(404)
        
    if request.method == "POST":
        c.execute("INSERT INTO rubrics(examination_id,criterion,max_marks,weightage,description) VALUES(?,?,?,?,?)",
                  (exam_id,request.form["criterion"],request.form["max_marks"],request.form["weightage"],request.form.get("description")))
        c.commit()
        flash("Rubric added.","success")
        
    return render_template("rubrics.html", exam=exam, rubrics=c.execute("SELECT * FROM rubrics WHERE examination_id=?",(exam_id,)).fetchall())


@app.route("/rubrics/<int:rubric_id>/edit", methods=["POST"])
@login_required("admin")
def edit_rubric(rubric_id):
    c = db()
    c.execute("UPDATE rubrics SET criterion=?,max_marks=?,weightage=?,description=? WHERE id=?", 
              (request.form["criterion"], request.form["max_marks"], request.form["weightage"], request.form.get("description"), rubric_id))
    c.commit()
    flash("Rubric updated.", "success")
    return redirect(request.referrer or url_for("examinations"))


@app.route("/rubrics/<int:rubric_id>/delete", methods=["POST"])
@login_required("admin")
def delete_rubric(rubric_id):
    c = db()
    c.execute("DELETE FROM rubrics WHERE id=?", (rubric_id,))
    c.commit()
    flash("Rubric removed.", "info")
    return redirect(request.referrer or url_for("examinations"))


@app.route("/slots", methods=["GET", "POST"])
@login_required("examiner")
def slots():
    c = db()
    assigned = c.execute("SELECT e.*,co.code FROM examinations e JOIN courses co ON co.id=e.course_id JOIN examiner_assignments a ON a.examination_id=e.id WHERE a.examiner_id=?",(g.user["id"],)).fetchall()
    
    if request.method == "POST":
        exam = c.execute("SELECT * FROM examinations WHERE id=?",(request.form["exam_id"],)).fetchone()
        assigned_ids = {e["id"] for e in assigned}
        
        if not exam or exam["id"] not in assigned_ids:
            flash("This examination is not assigned to you. Ask Admin to assign you before creating a slot.", "danger")
        elif exam["status"] == "booking_open":
            flash("This examination is Open student booking. Ask Admin to switch it to Open examiner slot creation before adding slots.", "warning")
        elif exam["status"] != "slot_creation":
            flash("Set the examination status to Open examiner slot creation before adding slots.", "danger")
        elif request.form["start_time"] >= request.form["end_time"]: 
            flash("End time must be after start time.","danger")
        else:
            c.execute("INSERT INTO slots(examination_id,examiner_id,slot_date,start_time,end_time,capacity) VALUES(?,?,?,?,?,?)",
                      (exam["id"],g.user["id"],request.form["slot_date"],request.form["start_time"],request.form["end_time"],request.form["capacity"]))
            c.commit()
            flash("Slot created.","success")
            
    myslots = c.execute("SELECT s.*,e.name,(SELECT count(*) FROM bookings b WHERE b.slot_id=s.id AND b.status='booked') booked FROM slots s JOIN examinations e ON e.id=s.examination_id WHERE s.examiner_id=? ORDER BY s.slot_date,s.start_time",(g.user["id"],)).fetchall()
    return render_template("slots.html", assigned=assigned, slots=myslots)


@app.route("/slots/<int:slot_id>/delete", methods=["POST"])
@login_required("examiner")
def delete_slot(slot_id):
    c = db()
    slot = c.execute("SELECT s.*,e.status AS exam_status,e.slot_start,e.slot_end,e.booking_start,e.booking_end FROM slots s JOIN examinations e ON e.id=s.examination_id WHERE s.id=? AND s.examiner_id=?",(slot_id,g.user["id"])).fetchone()
    booked = c.execute("SELECT count(*) FROM bookings WHERE slot_id=? AND status='booked'",(slot_id,)).fetchone()[0]
    
    if slot and not booked and exam_open(slot,"slots"): 
        c.execute("DELETE FROM slots WHERE id=?",(slot_id,))
        c.commit()
        flash("Slot deleted.","success")
    else: 
        flash("Only unbooked slots can be removed during the slot-creation period.","danger")
        
    return redirect(url_for("slots"))


@app.route("/slots/<int:slot_id>/edit", methods=["POST"])
@login_required("examiner")
def edit_slot(slot_id):
    c = db()
    slot = c.execute("SELECT s.*,e.status AS exam_status,e.slot_start,e.slot_end,e.booking_start,e.booking_end FROM slots s JOIN examinations e ON e.id=s.examination_id WHERE s.id=? AND s.examiner_id=?", (slot_id, g.user["id"])).fetchone()
    booked = c.execute("SELECT count(*) FROM bookings WHERE slot_id=? AND status='booked'", (slot_id,)).fetchone()[0]
    
    if not slot or booked or not exam_open(slot, "slots"):
        flash("Only unbooked slots can be edited during the slot-creation period.", "danger")
    elif request.form["start_time"] >= request.form["end_time"] or int(request.form["capacity"]) < 1:
        flash("Enter a valid time range and capacity.", "danger")
    else:
        c.execute("UPDATE slots SET slot_date=?,start_time=?,end_time=?,capacity=? WHERE id=?", 
                  (request.form["slot_date"], request.form["start_time"], request.form["end_time"], request.form["capacity"], slot_id))
        c.commit()
        flash("Slot updated.", "success")
        
    return redirect(url_for("slots"))


@app.route("/examiner/booked")
@login_required("examiner")
def examiner_booked():
    rows = db().execute("SELECT b.id booking_id,stu.name student,stu.email,e.name exam,s.slot_date,s.start_time,s.end_time,b.status,v.marks,v.remarks FROM bookings b JOIN users stu ON stu.id=b.student_id JOIN slots s ON s.id=b.slot_id JOIN examinations e ON e.id=s.examination_id LEFT JOIN evaluations v ON v.booking_id=b.id WHERE s.examiner_id=? ORDER BY s.slot_date,s.start_time,stu.name", (g.user["id"],)).fetchall()
    return render_template("booked_students.html", bookings=rows)


@app.route("/examiner/profile", methods=["GET", "POST"])
@login_required("examiner")
def examiner_profile():
    c = db()
    if request.method == "POST":
        name = request.form["name"].strip()
        department = request.form.get("department", "").strip()
        phone = request.form.get("phone", "").strip()
        if not name:
            flash("Name is required.", "danger")
        else:
            try:
                c.execute("UPDATE users SET name=?,department=?,phone=? WHERE id=? AND role='examiner'", (name, department, phone, g.user["id"]))
                if request.form.get("password"):
                    if len(request.form["password"]) < 6: 
                        raise ValueError("Password must be at least 6 characters.")
                    c.execute("UPDATE users SET password_hash=? WHERE id=? AND role='examiner'", (generate_password_hash(request.form["password"]), g.user["id"]))
                c.commit()
                flash("Profile updated.", "success")
            except ValueError as exc: 
                flash(str(exc), "danger")
                
    profile = c.execute("SELECT * FROM users WHERE id=? AND role='examiner'", (g.user["id"],)).fetchone()
    return render_template("examiner_profile.html", profile=profile)


@app.route("/book", methods=["GET", "POST"])
@login_required("student")
def book():
    c = db()
    if request.method == "POST":
        slot = c.execute("SELECT s.*,e.status AS exam_status,e.slot_start,e.slot_end,e.booking_start,e.booking_end,e.max_marks FROM slots s JOIN examinations e ON e.id=s.examination_id WHERE s.id=?",(request.form["slot_id"],)).fetchone()
        existing = c.execute("SELECT b.id FROM bookings b JOIN slots s ON s.id=b.slot_id WHERE b.student_id=? AND s.examination_id=? AND b.status IN ('booked','completed')",(g.user["id"],slot["examination_id"] if slot else -1)).fetchone()
        cancelled_same = c.execute("SELECT b.id FROM bookings b WHERE b.student_id=? AND b.slot_id=? AND b.status='cancelled'", (g.user["id"], slot["id"] if slot else -1)).fetchone()
        taken = c.execute("SELECT count(*) FROM bookings WHERE slot_id=? AND status='booked'",(slot["id"],)).fetchone()[0] if slot else 0
        
        if not slot or not exam_open(slot,"booking") or slot["status"] != "available": 
            flash("This slot is unavailable for booking.","danger")
        elif existing: 
            flash("You already have a booking or completed examination for this examination.","danger")
        elif cancelled_same: 
            flash("This slot was previously cancelled. Please choose another slot for this examination.", "danger")
        elif taken >= slot["capacity"]: 
            c.execute("UPDATE slots SET status='full' WHERE id=?",(slot["id"],))
            c.commit()
            flash("This slot just became full.","warning")
        else:
            c.execute("INSERT INTO bookings(student_id,slot_id,booked_at) VALUES(?,?,?)",(g.user["id"],slot["id"],datetime.now().isoformat()))
            if taken + 1 >= slot["capacity"]: 
                c.execute("UPDATE slots SET status='full' WHERE id=?",(slot["id"],))
            c.commit()
            flash("Slot booked successfully.","success")
        return redirect(url_for("book"))
        
    query = request.args.get("q","").strip()
    sql = "SELECT s.*,e.name,e.exam_type,e.status exam_status,e.booking_start,e.booking_end,co.code,u.name examiner,(SELECT count(*) FROM bookings b WHERE b.slot_id=s.id AND b.status='booked') booked FROM slots s JOIN examinations e ON e.id=s.examination_id JOIN courses co ON co.id=e.course_id JOIN users u ON u.id=s.examiner_id WHERE 1=1"
    args = []
    if query: 
        sql += " AND (e.name LIKE ? OR co.code LIKE ? OR e.exam_type LIKE ?)"
        args = [f"%{query}%"] * 3
        
    return render_template("book.html", slots=c.execute(sql+" ORDER BY s.slot_date,s.start_time",args).fetchall(), q=query)


@app.route("/student/examinations")
@login_required("student")
def student_examinations():
    c = db()
    q = request.args.get("q", "").strip()
    exam_type = request.args.get("exam_type", "").strip()
    course_id = request.args.get("course_id", "").strip()
    
    sql = "SELECT e.*,co.code,co.name course_name,(SELECT count(*) FROM slots s WHERE s.examination_id=e.id AND s.status='available') available_slots,(SELECT count(*) FROM slots s WHERE s.examination_id=e.id) total_slots FROM examinations e JOIN courses co ON co.id=e.course_id WHERE 1=1"
    args = []
    if q: 
        sql += " AND (e.name LIKE ? OR co.code LIKE ? OR co.name LIKE ?)"
        args += [f"%{q}%"] * 3
    if exam_type: 
        sql += " AND e.exam_type=?"
        args.append(exam_type)
    if course_id: 
        sql += " AND e.course_id=?"
        args.append(course_id)
        
    exams = c.execute(sql + " ORDER BY e.booking_end,e.name", args).fetchall()
    courses = c.execute("SELECT id,code,name FROM courses WHERE status='active' ORDER BY code").fetchall()
    return render_template("student_examinations.html", exams=exams, courses=courses, q=q, exam_type=exam_type, course_id=course_id)


@app.route("/student/profile", methods=["GET", "POST"])
@login_required("student")
def student_profile():
    c = db()
    if request.method == "POST":
        name = request.form["name"].strip()
        phone = request.form.get("phone", "").strip()
        if not name:
            flash("Name is required.", "danger")
        else:
            try:
                # Email is the immutable login identifier and cannot be changed after registration.
                c.execute("UPDATE users SET name=?,phone=? WHERE id=?", (name, phone, g.user["id"]))
                if request.form.get("password"):
                    if len(request.form["password"]) < 6: 
                        raise ValueError("Password must be at least 6 characters.")
                    c.execute("UPDATE users SET password_hash=? WHERE id=?", (generate_password_hash(request.form["password"]), g.user["id"]))
                c.commit()
                flash("Profile updated.", "success")
            except ValueError as exc: 
                flash(str(exc), "danger")
                
    profile = c.execute("SELECT * FROM users WHERE id=?", (g.user["id"],)).fetchone()
    return render_template("student_profile.html", profile=profile)


@app.route("/student/results")
@login_required("student")
def student_results():
    results = db().execute("SELECT v.marks,v.remarks,v.evaluated_at,e.name exam,e.exam_type,co.code,s.slot_date,s.start_time,ex.name examiner FROM evaluations v JOIN bookings b ON b.id=v.booking_id JOIN slots s ON s.id=b.slot_id JOIN examinations e ON e.id=s.examination_id JOIN courses co ON co.id=e.course_id JOIN users ex ON ex.id=v.examiner_id WHERE b.student_id=? AND v.published=1 ORDER BY v.evaluated_at DESC", (g.user["id"],)).fetchall()
    return render_template("student_results.html", results=results)


@app.route("/bookings/<int:booking_id>/cancel", methods=["POST"])
@login_required("student")
def cancel_booking(booking_id):
    c = db()
    row = c.execute("SELECT b.*,s.id slot_id,e.booking_end FROM bookings b JOIN slots s ON s.id=b.slot_id JOIN examinations e ON e.id=s.examination_id WHERE b.id=? AND b.student_id=?",(booking_id,g.user["id"])).fetchone()
    
    if row and row["status"]=="booked" and date.today().isoformat() <= row["booking_end"]:
        c.execute("UPDATE bookings SET status='cancelled' WHERE id=?",(booking_id,))
        c.execute("UPDATE slots SET status='available' WHERE id=? AND status='full'",(row["slot_id"],))
        c.commit()
        flash("Booking cancelled.","success")
    else: 
        flash("This booking can no longer be cancelled.","danger")
        
    return redirect(url_for("dashboard"))


@app.route("/evaluate", methods=["GET", "POST"])
@login_required("examiner")
def evaluate():
    c = db()
    if request.method == "POST":
        booking = c.execute("SELECT b.id,e.id examination_id,e.max_marks FROM bookings b JOIN slots s ON s.id=b.slot_id JOIN examinations e ON e.id=s.examination_id WHERE b.id=? AND s.examiner_id=? AND b.status='booked'",(request.form["booking_id"],g.user["id"])).fetchone()
        if booking:
            rubrics = c.execute("SELECT id,max_marks FROM rubrics WHERE examination_id=?", (booking["examination_id"],)).fetchall()
            scores = {}
            valid = True
            for rubric in rubrics:
                raw = request.form.get(f"rubric_{rubric['id']}", "0")
                try: 
                    value = float(raw)
                except ValueError: 
                    valid = False
                    break
                if value < 0 or value > rubric["max_marks"]: 
                    valid = False
                    break
                scores[rubric["id"]] = value
                
            total = sum(scores.values()) if rubrics else float(request.form.get("marks", 0))
            if total > booking["max_marks"] or not valid:
                flash("Marks must be valid and cannot exceed the examination maximum.", "danger")
            else:
                c.execute("INSERT OR REPLACE INTO evaluations(booking_id,examiner_id,marks,remarks,published,evaluated_at) VALUES(?,?,?,?,?,?)",(booking["id"],g.user["id"],total,request.form.get("remarks"),1 if request.form.get("published") else 0,datetime.now().isoformat()))
                evaluation_id = c.execute("SELECT id FROM evaluations WHERE booking_id=?", (booking["id"],)).fetchone()[0]
                for rubric_id, value in scores.items(): 
                    c.execute("INSERT OR REPLACE INTO evaluation_scores(evaluation_id,rubric_id,marks) VALUES(?,?,?)", (evaluation_id, rubric_id, value))
                c.execute("UPDATE bookings SET status='completed' WHERE id=?",(booking["id"],))
                c.commit()
                flash("Rubric evaluation saved.","success")
        return redirect(url_for("evaluate"))
        
    rows = c.execute("SELECT b.id booking_id,u.name student,e.name exam,e.id examination_id,e.max_marks,s.slot_date,(SELECT sum(max_marks) FROM rubrics r WHERE r.examination_id=e.id) rubric_total FROM bookings b JOIN slots s ON s.id=b.slot_id JOIN examinations e ON e.id=s.examination_id JOIN users u ON u.id=b.student_id LEFT JOIN evaluations v ON v.booking_id=b.id WHERE s.examiner_id=? AND b.status='booked' AND v.id IS NULL ORDER BY s.slot_date",(g.user["id"],)).fetchall()
    rubric_map = {row["booking_id"]: c.execute("SELECT * FROM rubrics WHERE examination_id=? ORDER BY id", (row["examination_id"],)).fetchall() for row in rows}
    return render_template("evaluate.html", bookings=rows, rubric_map=rubric_map)


@app.route("/admin/bookings", methods=["GET", "POST"])
@login_required("admin")
def admin_bookings():
    c = db()
    if request.method == "POST":
        booking_id, new_slot = request.form["booking_id"], request.form["slot_id"]
        target = c.execute("SELECT s.*,e.booking_end FROM slots s JOIN examinations e ON e.id=s.examination_id WHERE s.id=?", (new_slot,)).fetchone()
        current = c.execute("SELECT b.*,s.examination_id,s.id old_slot_id FROM bookings b JOIN slots s ON s.id=b.slot_id WHERE b.id=?", (booking_id,)).fetchone()
        taken = c.execute("SELECT count(*) FROM bookings WHERE slot_id=? AND status='booked' AND id!=?", (new_slot, booking_id)).fetchone()[0] if target else 0
        duplicate = c.execute("SELECT b.id FROM bookings b JOIN slots s ON s.id=b.slot_id WHERE b.student_id=? AND s.examination_id=? AND b.status='booked' AND b.id!=?", (current["student_id"], target["examination_id"] if target else -1, booking_id)).fetchone() if current else None
        
        if not target or not current or current["status"] != "booked" or target["status"] != "available" or target["examination_id"] != current["examination_id"] or taken >= target["capacity"] or duplicate:
            flash("Booking could not be rescheduled: choose a free slot for the same examination.", "danger")
        else:
            c.execute("UPDATE bookings SET slot_id=? WHERE id=?", (new_slot, booking_id))
            c.execute("UPDATE slots SET status='available' WHERE id=? AND status='full'", (current["old_slot_id"],))
            if taken + 1 >= target["capacity"]: 
                c.execute("UPDATE slots SET status='full' WHERE id=?", (new_slot,))
            c.commit()
            flash("Booking rescheduled.", "success")
        return redirect(url_for("admin_bookings"))
        
    rows = c.execute("SELECT b.*,stu.name student,e.name exam,e.id examination_id,s.slot_date,s.start_time,ex.name examiner FROM bookings b JOIN slots s ON s.id=b.slot_id JOIN examinations e ON e.id=s.examination_id JOIN users stu ON stu.id=b.student_id JOIN users ex ON ex.id=s.examiner_id ORDER BY s.slot_date").fetchall()
    slots_by_exam = {}
    for row in rows:
        slots_by_exam[row["examination_id"]] = c.execute("SELECT s.id,s.slot_date,s.start_time,ex.name examiner FROM slots s JOIN users ex ON ex.id=s.examiner_id WHERE s.examination_id=? AND s.status IN ('available','full') ORDER BY s.slot_date,s.start_time", (row["examination_id"],)).fetchall()
    return render_template("admin_bookings.html", bookings=rows, slots_by_exam=slots_by_exam)


@app.route("/admin/slots", methods=["GET", "POST"])
@login_required("admin")
def admin_slots():
    c = db()
    if request.method == "POST":
        slot_id, examiner_id = request.form["slot_id"], request.form["examiner_id"]
        valid = c.execute("SELECT id FROM users WHERE id=? AND role='examiner' AND status='active'", (examiner_id,)).fetchone()
        if valid:
            c.execute("UPDATE slots SET examiner_id=? WHERE id=?", (examiner_id, slot_id))
            c.commit()
            flash("Slot examiner changed.", "success")
        else: 
            flash("Select an active examiner.", "danger")
        return redirect(url_for("admin_slots"))
        
    slots = c.execute("SELECT s.*,e.name exam,e.id examination_id,ex.name examiner,(SELECT count(*) FROM bookings b WHERE b.slot_id=s.id AND b.status='booked') booked FROM slots s JOIN examinations e ON e.id=s.examination_id JOIN users ex ON ex.id=s.examiner_id ORDER BY s.slot_date,s.start_time").fetchall()
    examiners = c.execute("SELECT id,name FROM users WHERE role='examiner' AND status='active' ORDER BY name").fetchall()
    return render_template("admin_slots.html", slots=slots, examiners=examiners)


@app.route("/admin/users")
@login_required("admin")
def admin_users():
    users = db().execute("SELECT id,name,email,role,department,phone,status,created_at FROM users WHERE role!='admin' AND status='active' ORDER BY role,name").fetchall()
    return render_template("admin_users.html", users=users)


@app.route("/admin/approvals")
@login_required("admin")
def admin_approvals():
    users = db().execute("SELECT id,name,email,role,department,status,created_at FROM users WHERE role!='admin' AND status IN ('pending','inactive') ORDER BY CASE status WHEN 'pending' THEN 0 ELSE 1 END, role, name").fetchall()
    return render_template("admin_approvals.html", users=users)


@app.route("/admin/history")
@login_required("admin")
def admin_history():
    c = db()
    examinations = c.execute("SELECT e.id,e.name,e.status,co.code FROM examinations e JOIN courses co ON co.id=e.course_id ORDER BY e.id DESC").fetchall()
    bookings = c.execute("SELECT b.id,b.status,b.booked_at,stu.name student,e.name exam,co.code,s.slot_date,s.start_time,ex.name examiner,v.marks,v.published FROM bookings b JOIN users stu ON stu.id=b.student_id JOIN slots s ON s.id=b.slot_id JOIN examinations e ON e.id=s.examination_id JOIN courses co ON co.id=e.course_id JOIN users ex ON ex.id=s.examiner_id LEFT JOIN evaluations v ON v.booking_id=b.id ORDER BY b.booked_at DESC").fetchall()
    slots = c.execute("SELECT s.id,s.slot_date,s.start_time,s.end_time,s.status,s.capacity,e.name exam,ex.name examiner,(SELECT count(*) FROM bookings b WHERE b.slot_id=s.id) booking_count FROM slots s JOIN examinations e ON e.id=s.examination_id JOIN users ex ON ex.id=s.examiner_id ORDER BY s.slot_date DESC,s.start_time DESC").fetchall()
    return render_template("admin_history.html", examinations=examinations, bookings=bookings, slots=slots)


@app.route("/admin/search")
@login_required("admin")
def search():
    q = request.args.get("q","").strip()
    results = []; exams = []; bookings = []
    
    if q:
        like = f"%{q}%"
        c = db()
        results = c.execute("SELECT id,name,email,role,status FROM users WHERE name LIKE ? OR email LIKE ? OR CAST(id AS TEXT)=? ORDER BY role,name",(like,like,q)).fetchall()
        exams = c.execute("SELECT e.id,e.name,e.exam_type,e.status,co.code FROM examinations e JOIN courses co ON co.id=e.course_id WHERE e.name LIKE ? OR co.code LIKE ? OR CAST(e.id AS TEXT)=? ORDER BY e.id DESC",(like,like,q)).fetchall()
        bookings = c.execute("SELECT b.id,stu.name student,e.name exam,b.status,s.slot_date FROM bookings b JOIN users stu ON stu.id=b.student_id JOIN slots s ON s.id=b.slot_id JOIN examinations e ON e.id=s.examination_id WHERE stu.name LIKE ? OR e.name LIKE ? OR CAST(b.id AS TEXT)=? ORDER BY b.id DESC",(like,like,q)).fetchall()
        
    return render_template("search.html", q=q, results=results, exams=exams, bookings=bookings)


with app.app_context(): 
    init_db()

if __name__ == "__main__": 
    app.run(debug=True)