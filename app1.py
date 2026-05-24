import os
import math
import random
from datetime import datetime, date, timedelta
from io import BytesIO

from flask import Flask, render_template, redirect, url_for, request, flash, session, send_file
from flask_bcrypt import Bcrypt
from flask_login import LoginManager, login_user, login_required, logout_user, current_user, UserMixin
from flask_mail import Mail, Message
from werkzeug.utils import secure_filename
import mysql.connector
import pandas as pd
from reportlab.pdfgen import canvas
from reportlab.lib.pagesizes import letter
from functools import wraps
from apscheduler.schedulers.background import BackgroundScheduler
app = Flask(__name__)
app.secret_key = 'your_secret_key_here'  

bcrypt = Bcrypt(app)

# MySQL connection credentials
db = mysql.connector.connect(
    host="localhost",
    user="root",
    password="1234",
    database="test_db"
)
cursor = db.cursor(dictionary=True)

# Flask-Mail config
app.config.update(
    MAIL_SERVER='smtp.gmail.com',
    MAIL_PORT=587,
    MAIL_USE_TLS=True,
    MAIL_USERNAME='princekuldeep2022@gmail.com',
    MAIL_PASSWORD='rmblflbmclxcxnsk',
)
mail = Mail(app)

# Upload folder for profile photos
UPLOAD_FOLDER = 'static/uploads'
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif'}

# Flask-Login setup
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

# College location and radius
COLLEGE_LAT = 27.1432124
COLLEGE_LON = 81.9643807
ALLOWED_RADIUS_METERS = 100


def haversine(lat1, lon1, lat2, lon2):
    R = 6371000
    phi1 = math.radians(lat1)
    phi2 = math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlambda = math.radians(lon2 - lon1)
    a = math.sin(dphi / 2)**2 + math.cos(phi1)*math.cos(phi2)*math.sin(dlambda / 2)**2
    c = 2 * math.atan2(math.sqrt(a), math.sqrt(1 - a))
    return R * c


def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS


# User class for Flask-Login
class User(UserMixin):
    def __init__(self, id_, email, role, name, photo):
        self.id = id_
        self.email = email
        self.role = role
        self.name = name
        self.photo = photo


@login_manager.user_loader
def load_user(user_id):
    cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))
    user = cursor.fetchone()
    if user:
        return User(user['id'], user['email'], user['role'], user.get('name', ''), user.get('photo', 'default.png'))
    return None


def role_required(role):
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if not current_user.is_authenticated or current_user.role != role:
                flash("Access denied.", "danger")
                return redirect(url_for('login'))
            return f(*args, **kwargs)
        return decorated_function
    return decorator


# OTP utilities
def generate_otp():
    return f"{random.randint(100000, 999999)}"


def send_otp_email(email, otp):
    msg = Message(subject="Your OTP Code",
                  sender=app.config['MAIL_USERNAME'],
                  recipients=[email])
    msg.body = f"Your OTP code is: {otp}. It is valid for 5 minutes."
    mail.send(msg)


# Routes
@app.route('/')
@login_required
def home():
    if current_user.role == 'admin':
        return redirect(url_for('admin_dashboard'))
    else:
        return redirect(url_for('student_dashboard'))


@app.route('/signup', methods=['GET', 'POST'])
def signup():
    if request.method == 'POST':
        cr_no = request.form['cr_no']
        email = request.form['email']
        password = request.form['password']
        confirm_password = request.form['confirm_password']
        role = request.form.get('role', 'student')
        year = request.form['year']
        semester = request.form['semester']


        if len(cr_no) != 10 or not cr_no.isdigit():
            flash("CR.No must be exactly 10 digits.", "danger")
            return redirect(url_for('signup'))

        cursor.execute("SELECT * FROM users WHERE email = %s OR cr_no = %s", (email, cr_no))
        if cursor.fetchone():
            flash("User with this email or CR.No already exists.", "danger")
            return redirect(url_for('signup'))

        if password != confirm_password:
            flash("Passwords do not match.", "danger")
            return redirect(url_for('signup'))

        hashed_password = bcrypt.generate_password_hash(password).decode('utf-8')

        # cursor.execute(
        #     "INSERT INTO users (cr_no, email, password, role, photo, year, semester) VALUES (%s, %s, %s, %s,%s,%s ,%s)",
        #     (cr_no, email, hashed_password, role,  'default.png',year, semester)
        # )
        # db.commit()

       # ===== STORE TEMP USER DATA IN SESSION =====
        session['pending_user'] = {
            'cr_no': cr_no,
            'email': email,
            'password': hashed_password,
            'role': role,
            'year': year,
            'semester': semester,
            'photo': 'default.png'
        }

        # ===== GENERATE OTP =====
        otp = generate_otp()
        session['otp'] = otp
        session['otp_expiry'] = (datetime.utcnow() + timedelta(minutes=5)).timestamp()

        # ===== SEND OTP EMAIL (HTML FORMAT) =====
        msg = Message(subject="OTP Verification",
                      sender=app.config['MAIL_USERNAME'],
                      recipients=[email])
        msg.html = f"""
        <h2>OTP Verification</h2>
        <p>Hello, your OTP code is: <b style="font-size:18px">{otp}</b></p>
        <p>This OTP is valid for 5 minutes.</p>
        """
        mail.send(msg)

        flash("OTP sent to your email. Please verify to complete signup.", "info")
        return redirect(url_for('otp_verify'))

    return render_template('signup.html')


# ===== OTP VERIFY ROUTE =====
@app.route('/otp-verify', methods=['GET', 'POST'])
def otp_verify():
    if request.method == 'POST':
        user_otp = request.form.get('otp')
        otp = session.get('otp')
        otp_expiry = session.get('otp_expiry')
        pending_user = session.get('pending_user')

        if not otp or not pending_user:
            flash("OTP session expired. Please signup again.", "danger")
            return redirect(url_for('signup'))

        if datetime.utcnow().timestamp() > otp_expiry:
            flash("OTP expired. Please signup again.", "danger")
            session.pop('otp', None)
            session.pop('otp_expiry', None)
            session.pop('pending_user', None)
            return redirect(url_for('signup'))

        if user_otp == otp:
            # ===== INSERT USER INTO DATABASE ONLY AFTER OTP VERIFIED =====
            cursor.execute(
                "INSERT INTO users (cr_no, email, password, role, photo, year, semester) VALUES (%s, %s, %s, %s, %s, %s, %s)",
                (
                    pending_user['cr_no'],
                    pending_user['email'],
                    pending_user['password'],
                    pending_user['role'],
                    pending_user['photo'],
                    pending_user['year'],
                    pending_user['semester']
                )
            )
            db.commit()

            # ===== LOGIN USER =====
            cursor.execute("SELECT * FROM users WHERE email = %s", (pending_user['email'],))
            user = cursor.fetchone()
            user_obj = User(
                user['id'], user['email'], user['role'],
                user.get('name', ''), user.get('photo', 'default.png')
            )
            login_user(user_obj)

            # ===== CLEAR SESSION =====
            session.pop('otp', None)
            session.pop('otp_expiry', None)
            session.pop('pending_user', None)

            flash("OTP verified! Signup completed and logged in.", "success")
            return redirect(url_for('home'))
        else:
            flash("Invalid OTP. Please try again.", "danger")

    return render_template('otp_verify.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form['email']
        password = request.form['password']
        selected_role = request.form['role']

        cursor.execute("SELECT * FROM users WHERE email = %s", (email,))
        user = cursor.fetchone()

        if user and bcrypt.check_password_hash(user['password'], password):
            db_role = user['role']

            if db_role == "student" and selected_role != "student":
                flash("Role mismatch! You are only allowed as Student.", "danger")
                return redirect(url_for('login'))

            user_obj = User(
                user['id'], user['email'], user['role'],
                user.get('name', ''), user.get('photo', 'default.png')
            )
            login_user(user_obj)
            flash("Logged in successfully.", "success")

            if selected_role == 'admin':
                return redirect(url_for('admin_dashboard'))
            else:
                return redirect(url_for('student_dashboard'))
        else:
            flash("Invalid email or password.", "danger")

    return render_template('login.html')


@app.route('/logout')
@login_required
def logout():
    logout_user()
    flash("Logged out.", "info")
    return redirect(url_for('login'))


@app.route('/student/dashboard', methods=['GET', 'POST'])
@login_required
def student_dashboard():
    # Access control: allow if user is normal student, or admin who wants to access student dashboard
    if current_user.role not in ['student', 'admin']:
        flash("Access denied.", "danger")
        return redirect(url_for('login'))

    today = date.today()
    cursor.execute("SELECT * FROM attendance WHERE student_id = %s AND date = %s", (current_user.id, today))
    attendance = cursor.fetchone()

    # 1) Handle profile photo upload
    if request.method == 'POST' and 'photo' in request.files and request.files['photo'].filename != '':
        file = request.files['photo']
        if file and allowed_file(file.filename):
            ext = file.filename.rsplit('.', 1)[1].lower()
            filename = secure_filename(f"user_{current_user.id}_{int(datetime.utcnow().timestamp())}.{ext}")
            filepath = os.path.join(UPLOAD_FOLDER, filename)

            try:
                cursor.execute("SELECT photo FROM users WHERE id = %s", (current_user.id,))
                old_photo = cursor.fetchone()
                if old_photo and old_photo['photo'] != 'default.png':
                    old_path = os.path.join(UPLOAD_FOLDER, old_photo['photo'])
                    if os.path.exists(old_path):
                        os.remove(old_path)

                file.save(filepath)
                cursor.execute("UPDATE users SET photo = %s WHERE id = %s", (filename, current_user.id))
                db.commit()
                flash("Profile photo updated.", "success")
            except Exception as e:
                app.logger.exception("Error saving photo")
                flash("Error uploading photo. Try again.", "danger")

            return redirect(url_for('student_dashboard'))
        else:
            flash("Invalid file type for photo.", "danger")
            return redirect(url_for('student_dashboard'))

    # 2) Handle remove photo
    if request.method == 'POST' and 'remove_photo' in request.form:
        try:
            cursor.execute("SELECT photo FROM users WHERE id = %s", (current_user.id,))
            old_photo = cursor.fetchone()
            if old_photo and old_photo['photo'] != 'default.png':
                old_path = os.path.join(UPLOAD_FOLDER, old_photo['photo'])
                if os.path.exists(old_path):
                    os.remove(old_path)
            cursor.execute("UPDATE users SET photo = %s WHERE id = %s", ('default.png', current_user.id))
            db.commit()
            flash("Profile photo removed. Default photo set.", "info")
        except Exception as e:
            app.logger.exception("Error removing photo")
            flash("Error removing photo. Try again.", "danger")

        return redirect(url_for('student_dashboard'))

    # 3) Attendance submission
    if request.method == 'POST' and 'status' in request.form:
        status = request.form.get('status')
        lat_str = request.form.get('latitude')
        lon_str = request.form.get('longitude')

        try:
            lat = float(lat_str) if lat_str else None
            lon = float(lon_str) if lon_str else None
        except (TypeError, ValueError):
            lat = lon = None

        if lat is None or lon is None:
            flash("Location data missing or invalid.", "danger")
            return redirect(url_for('student_dashboard'))

        if status not in ['Present', 'Absent']:
            flash("Invalid attendance status.", "danger")
            return redirect(url_for('student_dashboard'))

        distance = haversine(COLLEGE_LAT, COLLEGE_LON, lat, lon)
        approved = distance <= ALLOWED_RADIUS_METERS

        if attendance:
            cursor.execute("UPDATE attendance SET status = %s, approved = %s WHERE id = %s",
                           (status, approved, attendance['id']))
        else:
            cursor.execute("INSERT INTO attendance (student_id, date, status, approved) VALUES (%s, %s, %s, %s)",
                           (current_user.id, today, status, approved))
        db.commit()

        if approved:
            flash("Attendance marked and automatically approved (inside campus).", "success")
        else:
            flash("Attendance marked but outside campus area; approval pending.", "warning")

        return redirect(url_for('student_dashboard'))

    # 4) GET view
    cursor.execute("SELECT photo FROM users WHERE id = %s", (current_user.id,))
    row = cursor.fetchone()
    photo = row['photo'] if row and row.get('photo') else 'default.png'

    cursor.execute("SELECT COUNT(*) AS total_present FROM attendance WHERE student_id=%s AND status='Present'", (current_user.id,))
    present = cursor.fetchone()['total_present']

    cursor.execute("SELECT COUNT(*) AS total_absent FROM attendance WHERE student_id=%s AND status='Absent'", (current_user.id,))
    absent = cursor.fetchone()['total_absent']

    return render_template(
        'student_dashboard.html',
        attendance_status=attendance['status'] if attendance else None,
        photo=photo,
        today=today,
        present=present,
        absent=absent
    )


@app.route('/student/download/<string:filetype>')
@login_required
def download_attendance(filetype):
    # Allow both student role and admin who wants student dashboard
    if current_user.role not in ['student', 'admin']:
        flash("Access denied.", "danger")
        return redirect(url_for('login'))

    cursor.execute(
        "SELECT date, status, approved FROM attendance WHERE student_id = %s ORDER BY date",
        (current_user.id,)
    )
    records = cursor.fetchall()

    data = [{
        'Date': r['date'].strftime('%d-%m-%Y'),
        'Status': r['status'],
        'Approved': 'Yes' if r['approved'] else 'No'
    } for r in records]

    if filetype == 'excel':
        df = pd.DataFrame(data)
        output = BytesIO()
        with pd.ExcelWriter(output, engine='openpyxl') as writer:
            df.to_excel(writer, index=False, sheet_name='Attendance')
        output.seek(0)
        return send_file(output, download_name='attendance.xlsx', as_attachment=True)

    elif filetype == 'pdf':
        output = BytesIO()
        p = canvas.Canvas(output, pagesize=letter)
        width, height = letter
        p.setFont("Helvetica-Bold", 14)
        p.drawString(30, height - 30, f"Attendance Report for {current_user.email}")
        p.setFont("Helvetica-Bold",12)
        y = height - 60
        p.drawString(30, y, "Date")
        p.drawString(150, y, "Status")
        p.drawString(250, y, "Approved")
        y -= 25
        p.setFont("Helvetica",12)
        p.line(30,y+10,400,y+10)

        for row in data:
            p.drawString(30, y, row['Date'])
            p.drawString(150, y, row['Status'])
            p.drawString(250, y, row['Approved'])
            y -= 25
            if y < 40:
                p.showPage()
                y = height - 40
                p.setFont("Helvetica-Bold",12)
                p.drawString(30, y, row['Date'])
                p.drawString(150, y, row['Status'])
                p.drawString(250, y, row['Approved'])
                y -= 15
                p.setFont("Helvetica",12)
                p.line(30,y+5,400,y+5)

        p.save()
        output.seek(0)
        return send_file(output, download_name='attendance.pdf', as_attachment=True)

    else:
        flash("Invalid file type.", "danger")
        return redirect(url_for('student_dashboard'))


#  ADMIN DASHBOARD ROUTE
@app.route('/admin', methods=['GET', 'POST'])
@login_required
@role_required('admin')
def admin_dashboard():
    cr_no = None

    # If filter form submitted (only CR number)
    if request.method == 'POST':
        cr_no = request.form.get('cr_no')
        return redirect(url_for('admin_dashboard', cr_no=cr_no))

    # Get CR number from URL params (if any)
    cr_no = request.args.get('cr_no')

    # Base Query: show today's attendance by default
    query = """
        SELECT attendance.id AS attendance_id,
               users.id AS user_id,
               users.email, users.cr_no, users.photo,
               users.year, users.semester,
               attendance.date, attendance.status, attendance.approved,
               users.role
        FROM attendance
        JOIN users ON attendance.student_id = users.id
    """
    params = []

    # If CR number provided, filter for that student (show all attendance)
    if cr_no and cr_no.strip():
        query += " WHERE users.cr_no LIKE %s"
        params.append(f"%{cr_no.strip()}%")
    else:
        # No CR number: show only today's attendance
        today = date.today()
        query += " WHERE DATE(attendance.date) = %s"
        params.append(today)

    query += " ORDER BY attendance.date DESC"

    cursor.execute(query, tuple(params))
    records = cursor.fetchall()

    return render_template('admin_dashboard.html',
    records=records,
    selected_cr_no=cr_no or '')

@app.route('/update_approval/<int:attendance_id>/<string:action>', methods=['POST'])
@login_required
@role_required('admin')
def update_approval(attendance_id, action):
    if action == "approve":
        cursor.execute("UPDATE attendance SET approved = TRUE WHERE id = %s", (attendance_id,))
    elif action == "disapprove":
        cursor.execute("UPDATE attendance SET approved = FALSE WHERE id = %s", (attendance_id,))
    db.commit()
    flash("Attendance updated successfully!", "success")
    return redirect(url_for('admin_dashboard'))


@app.route('/make_admin/<int:user_id>', methods=['POST'])
@login_required
@role_required('admin')
def make_admin(user_id):
    cursor.execute("UPDATE users SET role = 'admin' WHERE id = %s", (user_id,))
    db.commit()
    flash("User promoted to admin successfully!", "success")
    return redirect(url_for('admin_dashboard'))


@app.route('/remove_admin/<int:user_id>', methods=['POST'])
@login_required
@role_required('admin')
def remove_admin(user_id):
    cursor.execute("UPDATE users SET role = 'student' WHERE id = %s", (user_id,))
    db.commit()
    flash("User removed from admin role successfully!", "success")
    return redirect(url_for('admin_dashboard'))


#  DELETE STUDENT ROUTE (Admin Only)
@app.route('/delete_student/<int:user_id>', methods=['POST'])
@login_required
@role_required('admin')
def delete_student(user_id):
    try:
        # First delete all attendance records linked with this user
        cursor.execute("DELETE FROM attendance WHERE student_id = %s", (user_id,))

        # Then delete the user itself
        cursor.execute("DELETE FROM users WHERE id = %s AND role = 'student'", (user_id,))
        db.commit()

        flash("Student deleted successfully!", "success")
    except Exception as e:
        flash(f"Error deleting student: {str(e)}", "danger")

    return redirect(url_for('admin_dashboard'))

@app.route('/admin/create_user', methods=['GET', 'POST'])
@login_required
@role_required('admin')
def create_user():
    if request.method == 'POST':
        cr_no = request.form.get('cr_no').strip()
        email = request.form.get('email').strip()
        password = request.form.get('password')
        confirm_password = request.form.get('confirm_password')
        year = request.form.get('year')
        semester = request.form.get('semester')

        # ✅ Basic validations
        if not cr_no or not email or not password or not confirm_password or not year or not semester:
            flash("Please fill all fields.", "danger")
            return redirect(url_for('create_user'))

        if password != confirm_password:
            flash("Passwords do not match.", "danger")
            return redirect(url_for('create_user'))

        # ✅ Hash the password
        hashed_password = bcrypt.generate_password_hash(password).decode('utf-8')

        # ✅ Insert into DB
        try:
            cursor.execute("""
                INSERT INTO users (cr_no, email, password, year, semester, role)
                VALUES (%s, %s, %s, %s, %s, 'student')
            """, (cr_no, email, hashed_password, year, semester))
            db.commit()
            flash("User created successfully!", "success")
            return redirect(url_for('admin_dashboard'))
        except Exception as e:
            db.rollback()
            flash(f"Error creating user: {str(e)}", "danger")
            return redirect(url_for('create_user'))

    # GET request → render form
    return render_template('create_user.html')


def mark_absent_for_missing_or_unapproved_students():
    """Automatically mark students Absent at 5 PM if they haven't marked attendance OR not approved."""
    with app.app_context():
        try:
            today = date.today()

            # 1️⃣ Get all students
            cursor.execute("SELECT id FROM users WHERE role = 'student'")
            students = cursor.fetchall()

            for s in students:
                student_id = s['id']

                # 2️⃣ Check today's attendance
                cursor.execute(
                    "SELECT id, approved, status FROM attendance WHERE student_id = %s AND date = %s",
                    (student_id, today)
                )
                record = cursor.fetchone()

                # 3️⃣ Case 1: No attendance record → mark Absent
                if not record:
                    cursor.execute("""
                        INSERT INTO attendance (student_id, date, status, approved)
                        VALUES (%s, %s, %s, %s)
                    """, (student_id, today, 'Absent', True))

                # 4️⃣ Case 2: Attendance exists but not approved → mark Absent
                elif record and not record['approved']:
                    cursor.execute("""
                        UPDATE attendance
                        SET status = %s, approved = %s
                        WHERE id = %s
                    """, ('Absent', True, record['id']))

            db.commit()
            app.logger.info(f"[AUTO-ATTENDANCE] Ran at {datetime.now()} — Unmarked or unapproved students marked Absent.")

        except Exception as e:
            app.logger.exception("Error in auto attendance job")

            scheduler = BackgroundScheduler()
            scheduler.add_job(
    mark_absent_for_missing_or_unapproved_students,
    trigger='cron',
    hour=17,  # 5:00 PM local time
    minute=0,
    id='auto_absent_job'
)
        scheduler.start()


if __name__ == '__main__':
    app.run(debug=True)