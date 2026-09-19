from flask import Flask, render_template, session, redirect, request, url_for, flash, send_file, jsonify, abort, Response
from functools import wraps
import click
from pymongo import MongoClient
from gridfs import GridFS
from passlib.hash import pbkdf2_sha256
import uuid
import hmac
import mimetypes
import os
import re
import secrets
from werkzeug.utils import secure_filename
from flask_wtf.csrf import CSRFProtect
from datetime import datetime, timedelta
from flask.json.provider import DefaultJSONProvider
from bson import ObjectId
from bson.errors import InvalidId
from io import BytesIO
from urllib.parse import quote, urlparse
from werkzeug.exceptions import RequestEntityTooLarge
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
from reportlab.lib.styles import getSampleStyleSheet
from dotenv import load_dotenv

from sms import send_sms

# Load environment variables
load_dotenv()

DEBUG = os.getenv('FLASK_DEBUG') == '1'

# Initialize Flask app
# static files live in public/ so vercel serves them straight from its cdn
app = Flask(__name__, static_folder='public/static')
app.secret_key = os.environ['SECRET_KEY']
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=not DEBUG,
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    MAX_CONTENT_LENGTH=4 * 1024 * 1024,
)
csrf = CSRFProtect(app)

class MongoJSONProvider(DefaultJSONProvider):
    def default(self, o):
        if isinstance(o, ObjectId):
            return str(o)
        if isinstance(o, datetime):
            return o.isoformat()
        return super().default(o)

app.json = MongoJSONProvider(app)

# Configure file uploads (files are stored in MongoDB, see save_upload below)
ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'pdf'}

MIN_PASSWORD_LENGTH = 8
MAX_LOGIN_ATTEMPTS = 5
LOCKOUT_MINUTES = 15

# Database setup
client = MongoClient(os.getenv("MONGO_URI"))
db = client.kobatela
uploads_fs = GridFS(db, collection='uploads')

# Collections
users = db.users
col_medical_history = db.medical_history
col_medications = db.medications
col_vaccines = db.vaccines
col_lab_reports = db.lab_reports
col_emergency_notes = db.emergency_notes
col_reminders = db.reminders
col_care_circle = db.care_circle
col_access_log = db.access_log

# Helper functions
def allowed_file(filename):
    return '.' in filename and \
           filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

def in_demo():
    return bool(session.get('user', {}).get('demo'))

def save_upload(file, folder):
    if in_demo():
        flash("File uploads are turned off in the demo account", "info")
        return None
    ext = file.filename.rsplit('.', 1)[1].lower()
    filename = f"{uuid.uuid4().hex}.{ext}"
    uploads_fs.put(file.stream.read(), filename=filename, folder=folder,
                   content_type=mimetypes.guess_type(filename)[0] or 'application/octet-stream')
    return filename

def find_upload(folder, filename):
    """The stored file, or None if it isn't there."""
    if not filename:
        return None
    return uploads_fs.find_one({"filename": secure_filename(filename), "folder": folder})

def delete_upload(folder, filename):
    stored = find_upload(folder, filename)
    if stored:
        uploads_fs.delete(stored._id)

def send_upload(stored, as_attachment=False, download_name=None):
    return send_file(
        BytesIO(stored.read()),
        mimetype=stored.content_type or 'application/octet-stream',
        as_attachment=as_attachment,
        download_name=download_name or stored.filename,
    )

def login_required(f):
    @wraps(f)
    def wrap(*args, **kwargs):
        if 'logged_in' in session:
            return f(*args, **kwargs)
        flash("Please log in to access this page", "error")
        return redirect(url_for('login'))
    return wrap

@app.errorhandler(InvalidId)
def invalid_record_id(e):
    flash("Record not found", "error")
    return redirect(url_for('dashboard'))

@app.errorhandler(RequestEntityTooLarge)
def file_too_big(e):
    flash("That file is too big. The limit is 4 MB, try a smaller photo or a compressed PDF.", "error")
    back = request.referrer
    if back and urlparse(back).netloc == request.host:
        return redirect(back)
    return redirect(url_for('dashboard'))

@app.after_request
def security_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['Referrer-Policy'] = 'same-origin'
    return response

#########################################################################################################################################################################################################################
class UserService:
    @staticmethod
    def get_by_id(user_id):
        return users.find_one({"_id": ObjectId(user_id)})
    
    @staticmethod
    def get_by_email(email):
        return users.find_one({"email": email})
    
    @staticmethod
    def create(user_data):
        user_data['_id'] = ObjectId()
        user_data['password'] = pbkdf2_sha256.hash(user_data['password'])
        user_data['created_at'] = datetime.utcnow()
        return users.insert_one(user_data)
    
    @staticmethod
    def update(user_id, updates):
        return users.update_one(
            {"_id": ObjectId(user_id)},
            {"$set": updates}
        )

class MedicalHistoryService:
    @staticmethod
    def get_all(user_id):
        return list(col_medical_history.find({"user_id": ObjectId(user_id)}).sort("date", -1))
    
    @staticmethod
    def get_by_id(entry_id, user_id):
        return col_medical_history.find_one({
            "_id": ObjectId(entry_id),
            "user_id": ObjectId(user_id)
        })
    
    @staticmethod
    def create(user_id, data, filename=None):
        entry = {
            "user_id": ObjectId(user_id),
            "type": data.get('type'),
            "details": data.get('details'),
            "date": datetime.strptime(data.get('date'), '%Y-%m-%d') if data.get('date') else None,
            "notes": data.get('notes'),
            "filename": filename,
            "created_at": datetime.utcnow()
        }
        return col_medical_history.insert_one(entry)
    
    @staticmethod
    def update(entry_id, user_id, data, filename=None):
        updates = {
            "type": data.get('type'),
            "details": data.get('details'),
            "date": datetime.strptime(data.get('date'), '%Y-%m-%d') if data.get('date') else None,
            "notes": data.get('notes'),
            "updated_at": datetime.utcnow()
        }
        if filename is not None:
            updates['filename'] = filename
        return col_medical_history.update_one(
            {"_id": ObjectId(entry_id),
            "user_id": ObjectId(user_id)},
            {"$set": updates}
        )
    
    @staticmethod
    def delete(entry_id, user_id):
        
        entry = col_medical_history.find_one({
            "_id": ObjectId(entry_id),
            "user_id": ObjectId(user_id)
        })
        if entry:
            delete_upload('medical_history', entry.get('filename'))
    
        return col_medical_history.delete_one({
            "_id": ObjectId(entry_id),
            "user_id": ObjectId(user_id)
        })

class MedicationService:
    @staticmethod
    def get_all(user_id):
        return list(col_medications.find({"user_id": ObjectId(user_id)}).sort("created_at", -1))
    
    @staticmethod
    def get_by_id(med_id, user_id):
        return col_medications.find_one({
            "_id": ObjectId(med_id),
            "user_id": ObjectId(user_id)
        })
    
    @staticmethod
    def create(user_id, data, filename=None):
        medication = {
            "user_id": ObjectId(user_id),
            "name": data.get('name'),
            "dosage": data.get('dosage'),
            "frequency": data.get('frequency'),
            "times": data.getlist('times'),
            "notes": data.get('notes'),
            "attachment": filename,
            "created_at": datetime.utcnow()
        }
        return col_medications.insert_one(medication)
    
    @staticmethod
    def update(med_id, user_id, data, filename=None):
        updates = {
            "name": data.get('name'),
            "dosage": data.get('dosage'),
            "frequency": data.get('frequency'),
            "times": data.getlist('times'),
            "notes": data.get('notes'),
            "updated_at": datetime.utcnow()
        }
        if filename is not None:
            updates['attachment'] = filename
        
        return col_medications.update_one(
            {"_id": ObjectId(med_id),
            "user_id": ObjectId(user_id)},
            {"$set": updates}
        )
    
    @staticmethod
    def delete(med_id, user_id):

        medication = col_medications.find_one({
            "_id": ObjectId(med_id),
            "user_id": ObjectId(user_id)
        })
        if medication:
            delete_upload('medications', medication.get('attachment'))

        return col_medications.delete_one({
            "_id": ObjectId(med_id),
            "user_id": ObjectId(user_id)
        })

class User:
    def start_session(self, user):
        session.clear()
        session.permanent = True
        session['logged_in'] = True
        session['user'] = session_user(user)
        return redirect(url_for('dashboard'))

    def signup(self):
        user_data = {
            "name": request.form.get('name', "").strip(),
            "email": (request.form.get('email') or "").strip(),
            "password": request.form.get('password'),
            "age": int(request.form.get('age', 0)) if request.form.get('age') else None,
            "gender": request.form.get('gender'),
            "weight": float(request.form.get('weight')) if request.form.get('weight') else None,
            "avatar_url": "",
            "role": "user"
        }

        if len(user_data['password'] or "") < MIN_PASSWORD_LENGTH:
            flash(f"Password must be at least {MIN_PASSWORD_LENGTH} characters", "error")
            return redirect(url_for('signup'))

        if UserService.get_by_email(user_data['email']):
            flash("Email already exists", "error")
            return redirect(url_for('signup'))

        if UserService.create(user_data):
            return self.start_session(user_data)
        
        flash("Signup failed", "error")
        return redirect(url_for('signup'))

    def login(self):
        email = (request.form.get('email') or "").strip()
        password = request.form.get('password') or ""
        user = UserService.get_by_email(email)

        if user and user.get('locked_until') and user['locked_until'] > datetime.utcnow():
            flash(f"Too many failed attempts. Try again in {LOCKOUT_MINUTES} minutes.", "error")
            return redirect(url_for('login'))
        
        if user and pbkdf2_sha256.verify(password, user['password']):
            UserService.update(user['_id'], {
                "last_login": datetime.utcnow(),
                "failed_logins": 0,
                "locked_until": None
            })
            return self.start_session(user)

        if user:
            failed = user.get('failed_logins', 0) + 1
            updates = {"failed_logins": failed}
            if failed >= MAX_LOGIN_ATTEMPTS:
                updates = {"failed_logins": 0, "locked_until": datetime.utcnow() + timedelta(minutes=LOCKOUT_MINUTES)}
            UserService.update(user['_id'], updates)
        
        flash("Invalid credentials", "error")
        return redirect(url_for('login'))

    def signout(self):
        session.clear()
        if request.args.get('next') == 'signup':
            return redirect(url_for('signup'))
        flash("You have been logged out", "info")
        return redirect(url_for('login'))

user_manager = User()

def session_user(user):
    return {
        "_id": str(user['_id']),
        "name": user.get('name', ""),
        "avatar_url": user.get('avatar_url', ""),
        "demo": bool(user.get('is_demo'))
    }

##################################################################################################################################################################################################################################
@app.context_processor
def inject_datetime():
    return {'datetime': datetime}

@app.template_filter('datetimeformat')
def datetimeformat(value, format='%Y-%m-%d %H:%M'):
    if value is None:
        return ""
    if isinstance(value, str):
        try:
            value = datetime.strptime(value, '%Y-%m-%d')
        except ValueError:
            return value
    return value.strftime(format)

#############################################################################################################################################################################################################################################################################
@app.route('/')
def home():
    if 'logged_in' in session:
        return redirect(url_for('dashboard'))
    return render_template('public/home.html')

@app.route('/about')
def about():
    return render_template('public/about.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if 'logged_in' in session:
        return redirect(url_for('dashboard'))
    
    if request.method == 'POST':
        return user_manager.login()
    
    return render_template('login.html')

@app.route('/signup', methods=['GET', 'POST'])
def signup():
    if 'logged_in' in session:
        return redirect(url_for('dashboard'))
    
    if request.method == 'POST':
        return user_manager.signup()
    
    return render_template('signup.html')

@app.route('/demo', methods=['POST'])
def demo():
    demo_user = users.find_one({"email": DEMO_EMAIL, "is_demo": True})
    if not demo_user:
        flash("The demo account isn't set up yet", "error")
        return redirect(url_for('home'))
    user_manager.start_session(demo_user)
    flash("You're in the demo account. Everything here is made up, so click around as much as you like.", "info")
    return redirect(url_for('dashboard'))

@app.route('/logout')
@login_required
def logout():
    return user_manager.signout()

def welcome_steps(user):
    """The getting started guide on the dashboard. Each step ticks itself off."""
    uid = user['_id']
    notes = col_emergency_notes.find_one({"user_id": uid}) or {}

    def has(collection, query=None):
        return collection.find_one({"user_id": uid, **(query or {})}) is not None

    return [
        {"title": "Start here: fill in your profile",
         "text": "Add your age, gender and weight so your health summary is complete.",
         "icon": "fa-user", "url": url_for('profile'), "action": "Open profile",
         "done": bool(user.get('age') and user.get('gender'))},
        {"title": "Add your emergency info",
         "text": "Blood type, allergies and who to call. It's the first thing a clinic needs.",
         "icon": "fa-exclamation-triangle", "url": url_for('emergency_notes'), "action": "Add emergency info",
         "done": bool(notes.get('blood_type') or notes.get('allergies') or notes.get('emergency_contacts'))},
        {"title": "Write down your medical history",
         "text": "Past illnesses, allergies, surgeries and hospital stays, while you still remember them.",
         "icon": "fa-notes-medical", "url": url_for('medical_history_create'), "action": "Add an entry",
         "done": has(col_medical_history)},
        {"title": "Add your medicines and vaccines",
         "text": "Then set reminders so you don't miss a dose or a booster.",
         "icon": "fa-pills", "url": url_for('medications_create'), "action": "Add a medication",
         "done": has(col_medications) or has(col_vaccines)},
        {"title": "Invite someone to your care circle",
         "text": "A partner, relative or health worker can check in on you from any phone.",
         "icon": "fa-users", "url": url_for('care_circle'), "action": "Open care circle",
         "done": col_care_circle.find_one({"owner_id": uid, "status": {"$ne": "revoked"}}) is not None},
    ]

# Dashboard Routes
@app.route('/dashboard')
@login_required
def dashboard():
    user_id = session['user']['_id']
    med_count = col_medications.count_documents({"user_id": ObjectId(user_id)})
    upcoming_reminders = list(col_reminders.find({
        "user_id": ObjectId(user_id),
        "due_date": {"$gte": datetime.utcnow()}
    }).sort("due_date", 1).limit(3))
    
    today = datetime.utcnow().replace(hour=0, minute=0, second=0, microsecond=0)
    next_vaccine = col_vaccines.find_one({
        "user_id": ObjectId(user_id),
        "booster_due": {"$gte": today}
    }, sort=[("booster_due", 1)])
    
    recent_lab = col_lab_reports.find_one(
        {"user_id": ObjectId(user_id)},
        sort=[("date", -1)]
    )

    user = UserService.get_by_id(user_id)
    hidden = session.get('guide_hidden') if in_demo() else user.get('guide_hidden')
    steps = welcome_steps(user)
    guide = steps if not hidden and not all(step['done'] for step in steps) else None
    
    return render_template('dashboard.html',
        guide=guide,
        med_count=med_count,
        reminders=upcoming_reminders,
        next_vaccine=next_vaccine,
        recent_lab=recent_lab,
        current_date=datetime.now().strftime('%B %d, %Y')
    )

@app.route('/welcome-guide/hide', methods=['POST'])
@login_required
def hide_welcome_guide():
    # the demo is shared, so only hide it for this visitor
    if in_demo():
        session['guide_hidden'] = True
    else:
        UserService.update(session['user']['_id'], {"guide_hidden": True})
    flash("Guide hidden. You can bring it back from your profile.", "info")
    return redirect(url_for('dashboard'))

@app.route('/welcome-guide/show', methods=['POST'])
@login_required
def show_welcome_guide():
    session.pop('guide_hidden', None)
    if not in_demo():
        UserService.update(session['user']['_id'], {"guide_hidden": False})
    return redirect(url_for('dashboard'))

# Profile Routes
@app.route('/profile', methods=['GET', 'POST'])
@login_required
def profile():
    user_id = session['user']['_id']
    user = UserService.get_by_id(user_id)
    
    if request.method == 'POST':
        if in_demo():
            flash("The demo profile can't be changed. Create your own account to try this.", "info")
            return redirect(url_for('profile'))
        updates = {}

        if 'name' in request.form:
            email = (request.form.get('email') or "").strip()
            existing = UserService.get_by_email(email)
            if existing and existing['_id'] != user['_id']:
                flash("That email is already used by another account", "error")
                return redirect(url_for('profile'))

            try:
                updates.update({
                    "name": request.form.get('name', "").strip(),
                    "email": email,
                    "age": int(request.form.get('age')) if request.form.get('age') else None,
                    "weight": float(request.form.get('weight')) if request.form.get('weight') else None,
                    "gender": request.form.get('gender'),
                })
            except ValueError:
                flash("Age and weight must be numbers", "error")
                return redirect(url_for('profile'))
        
        file = request.files.get('avatar')
        if file and allowed_file(file.filename):
            delete_upload('avatars', user.get('avatar'))
            filename = save_upload(file, 'avatars')
            updates['avatar'] = filename
            updates['avatar_url'] = url_for('avatar', v=filename[:8])
        
        if request.form.get('new_password'):
            new_password = request.form.get('new_password')
            if not pbkdf2_sha256.verify(request.form.get('current_password') or "", user['password']):
                flash("Current password is incorrect", "error")
                return redirect(url_for('profile'))
            if new_password != request.form.get('confirm_password'):
                flash("New passwords do not match", "error")
                return redirect(url_for('profile'))
            if len(new_password) < MIN_PASSWORD_LENGTH:
                flash(f"Password must be at least {MIN_PASSWORD_LENGTH} characters", "error")
                return redirect(url_for('profile'))
            updates['password'] = pbkdf2_sha256.hash(new_password)
        
        if updates:
            updates['updated_at'] = datetime.utcnow()
            UserService.update(user_id, updates)
        session['user'] = session_user(UserService.get_by_id(user_id))
        flash("Profile updated successfully", "success")
        return redirect(url_for('profile'))
    
    return render_template('profile.html', user=user)

@app.route('/avatar')
@login_required
def avatar():
    user = UserService.get_by_id(session['user']['_id'])
    filename = user.get('avatar') if user else None
    if not filename:
        return redirect(url_for('static', filename='images/default-avatar.svg'))
    stored = find_upload('avatars', secure_filename(filename))
    if not stored:
        return redirect(url_for('static', filename='images/default-avatar.svg'))
    return send_upload(stored)

# Medical History Routes
@app.route('/medical-history')
@login_required
def medical_history_list():
    user_id = session['user']['_id']
    history = MedicalHistoryService.get_all(user_id)
    return render_template('medical_history/list.html', history=history)

@app.route('/medical-history/create', methods=['GET', 'POST'])
@login_required
def medical_history_create():
    if request.method == 'POST':
        user_id = session['user']['_id']
        file = request.files.get('attachment')
        filename = None
        
        if file and allowed_file(file.filename):
            filename = save_upload(file, 'medical_history')
        
        try:
            MedicalHistoryService.create(user_id, request.form, filename)
            flash('Entry created successfully', 'success')
            return redirect(url_for('medical_history_list'))
        except Exception:
            app.logger.exception('Error creating entry')
            flash('Error creating entry. Please check the details and try again.', 'error')
    
    return render_template('medical_history/create.html')

@app.route('/medical-history/<entry_id>/edit', methods=['GET', 'POST'])
@login_required
def medical_history_edit(entry_id):
    user_id = session['user']['_id']
    entry = MedicalHistoryService.get_by_id(entry_id, user_id)
    
    if not entry:
        flash('Entry not found', 'error')
        return redirect(url_for('medical_history_list'))
    
    if request.method == 'POST':
        file = request.files.get('attachment')
        new_filename = save_upload(file, 'medical_history') if file and allowed_file(file.filename) else None
        
        try:
            MedicalHistoryService.update(entry_id, user_id, request.form, new_filename)
            if new_filename:
                delete_upload('medical_history', entry.get('filename'))
            flash('Entry updated successfully', 'success')
            return redirect(url_for('medical_history_list'))
        except Exception:
            app.logger.exception('Error updating entry')
            flash('Error updating entry. Please check the details and try again.', 'error')
    
    return render_template('medical_history/edit.html', entry=entry)

@app.route('/medical-history/<entry_id>/delete', methods=['POST'])
@login_required
def medical_history_delete(entry_id):
    user_id = session['user']['_id']
    result = MedicalHistoryService.delete(entry_id, user_id)
    
    if result.deleted_count > 0:
        flash('Entry deleted successfully', 'success')
    else:
        flash('Entry not found or could not be deleted', 'error')
    
    return redirect(url_for('medical_history_list'))

# Medication Routes
@app.route('/medications')
@login_required
def medications_list():
    user_id = session['user']['_id']
    meds = MedicationService.get_all(user_id)
    return render_template('medications/list.html', medications=meds)

@app.route('/medications/create', methods=['GET', 'POST'])
@login_required
def medications_create():
    if request.method == 'POST':
        user_id = session['user']['_id']
        file = request.files.get('attachment')
        filename = None
        
        if file and allowed_file(file.filename):
            filename = save_upload(file, 'medications')
        
        try:
            MedicationService.create(user_id, request.form, filename)
            flash('Medication added successfully', 'success')
            return redirect(url_for('medications_list'))
        except Exception:
            app.logger.exception('Error adding medication')
            flash('Error adding medication. Please check the details and try again.', 'error')
    
    return render_template('medications/create.html')

@app.route('/medications/<med_id>/edit', methods=['GET', 'POST'])
@login_required
def medications_edit(med_id):
    user_id = session['user']['_id']
    medication = MedicationService.get_by_id(med_id, user_id)
    
    if not medication:
        flash('Medication not found', 'error')
        return redirect(url_for('medications_list'))
    
    if request.method == 'POST':
        file = request.files.get('attachment')
        new_filename = save_upload(file, 'medications') if file and allowed_file(file.filename) else None
        
        try:
            MedicationService.update(med_id, user_id, request.form, new_filename)
            if new_filename:
                delete_upload('medications', medication.get('attachment'))
            flash('Medication updated successfully', 'success')
            return redirect(url_for('medications_list'))
        except Exception:
            app.logger.exception('Error updating medication')
            flash('Error updating medication. Please check the details and try again.', 'error')
    
    return render_template('medications/edit.html', medication=medication)

@app.route('/medications/<med_id>/delete', methods=['POST'])
@login_required
def medications_delete(med_id):
    user_id = session['user']['_id']
    result = MedicationService.delete(med_id, user_id)
    
    if result.deleted_count > 0:
        flash('Medication deleted successfully', 'success')
    else:
        flash('Medication not found or could not be deleted', 'error')
    
    return redirect(url_for('medications_list'))

# API Endpoints
@app.route('/api/medical-history', methods=['GET'])
@login_required
def api_medical_history():
    user_id = session['user']['_id']
    history = MedicalHistoryService.get_all(user_id)
    
    for entry in history:
        entry['_id'] = str(entry['_id'])
        if 'date' in entry and entry['date']:
            entry['date'] = entry['date'].isoformat()
    
    return jsonify({'success': True, 'data': history})

@app.route('/api/medical-history', methods=['POST'])
@login_required
def api_medical_history_create():
    user_id = session['user']['_id']
    data = request.get_json()
    
    try:
        result = MedicalHistoryService.create(user_id, data)
        return jsonify({
            'success': True,
            'message': 'Entry created',
            'id': str(result.inserted_id)
        }), 201
    except (ValueError, TypeError, AttributeError):
        return jsonify({'success': False, 'error': 'Invalid data'}), 400

@app.route('/view/medical-history/<entry_id>')
@login_required
def view_medical_history_attachment(entry_id):
    user_id = session['user']['_id']
    entry = MedicalHistoryService.get_by_id(entry_id, user_id)
    
    if not entry or not entry.get('filename'):
        flash('File not found', 'error')
        return redirect(url_for('medical_history_list'))
    
    stored = find_upload('medical_history', entry['filename'])
    
    if not stored:
        flash('File no longer available', 'error')
        return redirect(url_for('medical_history_list'))
    
    file_ext = entry['filename'].split('.')[-1].lower()
    
    if file_ext in ['png', 'jpg', 'jpeg', 'pdf']:
        return send_upload(stored)
    else:
        return send_upload(
            stored,
            as_attachment=True,
            download_name=os.path.basename(entry['filename'])
        )

class VaccineService:
    @staticmethod
    def get_all(user_id):
        return list(col_vaccines.find({"user_id": ObjectId(user_id)}).sort("date", -1))
    
    @staticmethod
    def get_by_id(vaccine_id, user_id):
        return col_vaccines.find_one({
            "_id": ObjectId(vaccine_id),
            "user_id": ObjectId(user_id)
        })
    
    @staticmethod
    def create(user_id, data, filename=None):
        vaccine = {
            "user_id": ObjectId(user_id),
            "name": data.get('name'),
            "date": datetime.strptime(data.get('date'), '%Y-%m-%d') if data.get('date') else None,
            "booster_due": datetime.strptime(data.get('booster_due'), '%Y-%m-%d') if data.get('booster_due') else None,
            "attachment": filename,
            "created_at": datetime.utcnow()
        }
        return col_vaccines.insert_one(vaccine)
    
    @staticmethod
    def update(vaccine_id, user_id, data, filename=None):
        updates = {
            "name": data.get('name'),
            "date": datetime.strptime(data.get('date'), '%Y-%m-%d') if data.get('date') else None,
            "booster_due": datetime.strptime(data.get('booster_due'), '%Y-%m-%d') if data.get('booster_due') else None,
            "nudged_at": None,
            "updated_at": datetime.utcnow()
        }
        if filename is not None:
            updates['attachment'] = filename
        return col_vaccines.update_one(
            {"_id": ObjectId(vaccine_id),
            "user_id": ObjectId(user_id)},
            {"$set": updates}
        )
    
    @staticmethod
    def delete(vaccine_id, user_id):
        vaccine = VaccineService.get_by_id(vaccine_id, user_id)
        if vaccine:
            delete_upload('vaccines', vaccine.get('attachment'))
        return col_vaccines.delete_one({
            "_id": ObjectId(vaccine_id),
            "user_id": ObjectId(user_id)
        })

class LabReportService:
    @staticmethod
    def get_all(user_id):
        return list(col_lab_reports.find({"user_id": ObjectId(user_id)}).sort("date", -1))
    
    @staticmethod
    def get_by_id(report_id, user_id):
        return col_lab_reports.find_one({
            "_id": ObjectId(report_id),
            "user_id": ObjectId(user_id)
        })
    
    @staticmethod
    def create(user_id, data, filename=None):
        report = {
            "user_id": ObjectId(user_id),
            "name": data.get('name'),
            "test_type": data.get('test_type'),
            "date": datetime.strptime(data.get('date'), '%Y-%m-%d') if data.get('date') else None,
            "notes": data.get('notes'),
            "filename": filename,
            "created_at": datetime.utcnow()
        }
        return col_lab_reports.insert_one(report)
    
    @staticmethod
    def update(report_id, user_id, data, filename=None):
        updates = {
            "name": data.get('name'),
            "test_type": data.get('test_type'),
            "date": datetime.strptime(data.get('date'), '%Y-%m-%d') if data.get('date') else None,
            "notes": data.get('notes'),
            "updated_at": datetime.utcnow()
        }
        if filename is not None:
            updates['filename'] = filename
        return col_lab_reports.update_one(
            {"_id": ObjectId(report_id),
            "user_id": ObjectId(user_id)},
            {"$set": updates}
        )
    
    @staticmethod
    def delete(report_id, user_id):
        report = LabReportService.get_by_id(report_id, user_id)
        if report:
            delete_upload('lab_reports', report.get('filename'))
        return col_lab_reports.delete_one({
            "_id": ObjectId(report_id),
            "user_id": ObjectId(user_id)
        })

class EmergencyNotesService:
    @staticmethod
    def get(user_id):
        return col_emergency_notes.find_one({"user_id": ObjectId(user_id)})
    
    @staticmethod
    def create_or_update(user_id, data, files=None):
        emergency_data = {
            "user_id": ObjectId(user_id),
            "blood_type": data.get('blood_type'),
            "allergies": data.get('allergies'),
            "medical_conditions": data.get('medical_conditions'),
            "emergency_contacts": data.get('emergency_contacts'),
            "updated_at": datetime.utcnow()
        }
        
        existing = EmergencyNotesService.get(user_id)
        if existing:
            if files:
                emergency_data['files'] = existing.get('files', []) + files
            else:
                emergency_data['files'] = existing.get('files', [])
            
            return col_emergency_notes.update_one(
                {"_id": existing['_id']},
                {"$set": emergency_data}
            )
        else:
            emergency_data['created_at'] = datetime.utcnow()
            emergency_data['files'] = files or []
            return col_emergency_notes.insert_one(emergency_data)
    
    @staticmethod
    def delete_file(user_id, filename):
        result = col_emergency_notes.update_one(
            {"user_id": ObjectId(user_id)},
            {"$pull": {"files": filename}}
        )
        if result.modified_count > 0:
            delete_upload('emergency', filename)
            return True
        return False

class ReminderService:
    @staticmethod
    def get_all(user_id):
        return list(col_reminders.find({"user_id": ObjectId(user_id)}).sort("due_date", 1))
    
    @staticmethod
    def get_upcoming(user_id, limit=3):
        return list(col_reminders.find({
            "user_id": ObjectId(user_id),
            "due_date": {"$gte": datetime.utcnow()}
        }).sort("due_date", 1).limit(limit))
    
    @staticmethod
    def get_by_id(reminder_id, user_id):
        return col_reminders.find_one({
            "_id": ObjectId(reminder_id),
            "user_id": ObjectId(user_id)
        })
    
    @staticmethod
    def create(user_id, data):
        reminder = {
            "user_id": ObjectId(user_id),
            "type": data.get('type'),
            "item_id": ObjectId(data.get('item_id')) if data.get('item_id') else None,
            "title": data.get('title'),
            "due_date": datetime.strptime(data.get('due_date'), '%Y-%m-%d') if data.get('due_date') else None,
            "notes": data.get('notes'),
            "created_at": datetime.utcnow()
        }
        return col_reminders.insert_one(reminder)
    
    @staticmethod
    def update(reminder_id, user_id, data):
        updates = {
            "title": data.get('title'),
            "due_date": datetime.strptime(data.get('due_date'), '%Y-%m-%d') if data.get('due_date') else None,
            "notes": data.get('notes'),
            "nudged_at": None,
            "updated_at": datetime.utcnow()
        }
        return col_reminders.update_one(
            {"_id": ObjectId(reminder_id),
            "user_id": ObjectId(user_id)},
            {"$set": updates}
        )
    
    @staticmethod
    def delete(reminder_id, user_id):
        return col_reminders.delete_one({
            "_id": ObjectId(reminder_id),
            "user_id": ObjectId(user_id)
        })

# Vaccine Routes
@app.route('/vaccines')
@login_required
def vaccines_list():
    user_id = session['user']['_id']
    vaccines = VaccineService.get_all(user_id)
    return render_template('vaccines/list.html', vaccines=vaccines)

@app.route('/vaccines/create', methods=['GET', 'POST'])
@login_required
def vaccines_create():
    if request.method == 'POST':
        user_id = session['user']['_id']
        file = request.files.get('attachment')
        filename = None
        
        if file and allowed_file(file.filename):
            filename = save_upload(file, 'vaccines')
        
        try:
            VaccineService.create(user_id, request.form, filename)
            flash('Vaccine record added successfully', 'success')
            return redirect(url_for('vaccines_list'))
        except Exception:
            app.logger.exception('Error adding vaccine')
            flash('Error adding vaccine. Please check the details and try again.', 'error')
    
    return render_template('vaccines/create.html')

@app.route('/vaccines/<vaccine_id>/edit', methods=['GET', 'POST'])
@login_required
def vaccines_edit(vaccine_id):
    user_id = session['user']['_id']
    vaccine = VaccineService.get_by_id(vaccine_id, user_id)
    
    if not vaccine:
        flash('Vaccine record not found', 'error')
        return redirect(url_for('vaccines_list'))
    
    if request.method == 'POST':
        file = request.files.get('attachment')
        new_filename = save_upload(file, 'vaccines') if file and allowed_file(file.filename) else None
        try:
            VaccineService.update(vaccine_id, user_id, request.form, new_filename)
            if new_filename:
                delete_upload('vaccines', vaccine.get('attachment'))
            flash('Vaccine record updated successfully', 'success')
            return redirect(url_for('vaccines_list'))
        except Exception:
            app.logger.exception('Error updating vaccine')
            flash('Error updating vaccine. Please check the details and try again.', 'error')
    
    return render_template('vaccines/edit.html', vaccine=vaccine)

@app.route('/vaccines/<vaccine_id>/delete', methods=['POST'])
@login_required
def vaccines_delete(vaccine_id):
    user_id = session['user']['_id']
    result = VaccineService.delete(vaccine_id, user_id)
    
    if result.deleted_count > 0:
        flash('Vaccine record deleted successfully', 'success')
    else:
        flash('Vaccine record not found or could not be deleted', 'error')
    
    return redirect(url_for('vaccines_list'))

# Lab Report Routes
@app.route('/lab-reports')
@login_required
def lab_reports_list():
    user_id = session['user']['_id']
    reports = LabReportService.get_all(user_id)
    
    return render_template('lab_reports/list.html', reports=reports)

@app.route('/lab-reports/create', methods=['GET', 'POST'])
@login_required
def lab_reports_create():
    if request.method == 'POST':
        user_id = session['user']['_id']
        file = request.files.get('report_file')
        filename = None
        
        if file and allowed_file(file.filename):
            filename = save_upload(file, 'lab_reports')
        
        try:
            LabReportService.create(user_id, request.form, filename)
            flash('Lab report uploaded successfully', 'success')
            return redirect(url_for('lab_reports_list'))
        except Exception:
            app.logger.exception('Error uploading lab report')
            flash('Error uploading lab report. Please check the details and try again.', 'error')
    
    return render_template('lab_reports/create.html')

@app.route('/lab-reports/<report_id>/delete', methods=['POST'])
@login_required
def lab_reports_delete(report_id):
    user_id = session['user']['_id']
    result = LabReportService.delete(report_id, user_id)
    
    if result.deleted_count > 0:
        flash('Lab report deleted successfully', 'success')
    else:
        flash('Lab report not found or could not be deleted', 'error')
    
    return redirect(url_for('lab_reports_list'))

@app.route('/lab-reports/<report_id>/edit', methods=['GET', 'POST'])
@login_required
def lab_reports_edit(report_id):
    user_id = session['user']['_id']
    report = LabReportService.get_by_id(report_id, user_id)
    
    if not report:
        flash('Lab report not found', 'error')
        return redirect(url_for('lab_reports_list'))
    
    if request.method == 'POST':
        file = request.files.get('report_file')
        new_filename = save_upload(file, 'lab_reports') if file and allowed_file(file.filename) else None
        try:
            LabReportService.update(report_id, user_id, request.form, new_filename)
            if new_filename:
                delete_upload('lab_reports', report.get('filename'))
            flash('Lab report updated successfully', 'success')
            return redirect(url_for('lab_reports_list'))
        except Exception:
            app.logger.exception('Error updating lab report')
            flash('Error updating lab report. Please check the details and try again.', 'error')
    
    return render_template('lab_reports/edit.html', report=report)


# Reminder Routes
@app.route('/reminders')
@login_required
def reminders_list():
    user_id = session['user']['_id']
    reminders = ReminderService.get_all(user_id)
    return render_template('reminders/list.html', reminders=reminders)

@app.route('/reminders/create', methods=['POST'])
@login_required
def reminders_create():
    user_id = session['user']['_id']
    try:
        ReminderService.create(user_id, request.form)
        flash('Reminder set successfully', 'success')
    except Exception:
        app.logger.exception('Error setting reminder')
        flash('Error setting reminder. Please check the details and try again.', 'error')
    
    return redirect(request.referrer or url_for('dashboard'))

@app.route('/reminders/<reminder_id>/delete', methods=['POST'])
@login_required
def reminders_delete(reminder_id):
    user_id = session['user']['_id']
    result = ReminderService.delete(reminder_id, user_id)
    
    if result.deleted_count > 0:
        flash('Reminder deleted successfully', 'success')
    else:
        flash('Reminder not found or could not be deleted', 'error')
    
    return redirect(url_for('reminders_list'))

@app.route('/reminders/<reminder_id>', methods=['POST'])
@login_required
def reminders_update(reminder_id):
    user_id = session['user']['_id']
    try:
        ReminderService.update(reminder_id, user_id, request.form)
        flash('Reminder updated successfully', 'success')
    except Exception:
        app.logger.exception('Error updating reminder')
        flash('Error updating reminder. Please check the details and try again.', 'error')
    
    return redirect(url_for('reminders_list'))

# API Endpoints for all resources
@app.route('/api/vaccines', methods=['GET'])
@login_required
def api_vaccines():
    user_id = session['user']['_id']
    vaccines = VaccineService.get_all(user_id)
    return jsonify({
        'success': True,
        'data': [{
            '_id': str(v['_id']),
            'name': v['name'],
            'date': v['date'].isoformat() if v.get('date') else None,
            'booster_due': v['booster_due'].isoformat() if v.get('booster_due') else None
        } for v in vaccines]
    })

@app.route('/api/lab-reports', methods=['GET'])
@login_required
def api_lab_reports():
    user_id = session['user']['_id']
    reports = LabReportService.get_all(user_id)
    return jsonify({
        'success': True,
        'data': [{
            '_id': str(r['_id']),
            'name': r['name'],
            'test_type': r['test_type'],
            'date': r['date'].isoformat() if r.get('date') else None
        } for r in reports]
    })

@app.route('/api/emergency-notes', methods=['GET'])
@login_required
def api_emergency_notes():
    user_id = session['user']['_id']
    notes = EmergencyNotesService.get(user_id)
    return jsonify({
        'success': True,
        'data': {
            'blood_type': notes.get('blood_type') if notes else None,
            'allergies': notes.get('allergies') if notes else None,
            'emergency_contacts': notes.get('emergency_contacts') if notes else None
        }
    })

@app.route('/api/reminders', methods=['GET'])
@login_required
def api_reminders():
    user_id = session['user']['_id']
    reminders = ReminderService.get_all(user_id)
    return jsonify({
        'success': True,
        'data': [{
            '_id': str(r['_id']),
            'title': r['title'],
            'due_date': r['due_date'].isoformat() if r.get('due_date') else None,
            'notes': r.get('notes')
        } for r in reminders]
    })

class PDFExportService:
    @staticmethod
    def _add_header(story, title, user=None):
        """Helper method to add consistent header to all PDFs"""
        styles = getSampleStyleSheet()
        
        story.append(Paragraph(title, styles['Title']))
        if user:
            story.append(Paragraph(f"Patient: {user.get('name', '')}", styles['Normal']))
            if user.get('age') and user.get('gender'):
                story.append(Paragraph(f"{user['age']} year old {user['gender']}", styles['Normal']))
        story.append(Spacer(1, 12))
        
        story.append(Paragraph(f"Generated on: {datetime.now().strftime('%B %d, %Y %H:%M')}", styles['Italic']))
        story.append(Spacer(1, 12))

    @staticmethod
    def _add_footer(story):
        """Helper method to add consistent footer to all PDFs"""
        styles = getSampleStyleSheet()
        story.append(Spacer(1, 12))
        story.append(Paragraph("Confidential Medical Document - Generated by Kobatela Health", 
                             styles['Italic']))

    @staticmethod
    def generate_health_summary(user_id):
        """Generate comprehensive health summary PDF"""
        buffer = BytesIO()
        doc = SimpleDocTemplate(buffer, pagesize=letter)
        styles = getSampleStyleSheet()
        story = []
        
        user = UserService.get_by_id(user_id)
        
        PDFExportService._add_header(story, "Comprehensive Health Summary", user)
        
        story.append(Paragraph("Personal Information", styles['Heading2']))
        personal_info = [
            f"Name: {user.get('name', '')}",
            f"Age: {user.get('age', '')}",
            f"Gender: {user.get('gender', '')}",
            f"Weight: {user.get('weight', '')} kg" if user.get('weight') else ""
        ]
        story.append(Paragraph("<br/>".join(filter(None, personal_info)), styles['Normal']))
        story.append(Spacer(1, 12))
        
        history = MedicalHistoryService.get_all(user_id)
        if history:
            story.append(Paragraph("Medical History", styles['Heading2']))
            for item in history:
                date_str = item['date'].strftime('%b %d, %Y') if item.get('date') else 'No date'
                story.append(Paragraph(
                    f"<b>{item['type']}</b> ({date_str}): {item['details']}",
                    styles['Normal']
                ))
                if item.get('notes'):
                    story.append(Paragraph(
                    f"<i>Notes:</i> {item['notes']}",
                    styles['Normal']
                ))
                story.append(Spacer(1, 8))
            story.append(Spacer(1, 12))
        
        meds = MedicationService.get_all(user_id)
        if meds:
            story.append(Paragraph("Current Medications", styles['Heading2']))
            for med in meds:
                story.append(Paragraph(
                    f"<b>{med['name']}</b> ({med['dosage']}) - {med['frequency']}",
                    styles['Normal']
                ))
                if med.get('times'):
                    story.append(Paragraph(
                        f"Times: {', '.join(med['times'])}",
                        styles['Normal']
                    ))
                if med.get('notes'):
                    story.append(Paragraph(
                        f"<i>Notes:</i> {med['notes']}",
                        styles['Normal']
                    ))
                story.append(Spacer(1, 8))
            story.append(Spacer(1, 12))
        
        vax = VaccineService.get_all(user_id)
        if vax:
            story.append(Paragraph("Vaccination Records", styles['Heading2']))
            for vaccine in vax:
                date_str = vaccine['date'].strftime('%b %d, %Y') if vaccine.get('date') else 'No date'
                booster_str = f"<br/>Booster due: {vaccine['booster_due'].strftime('%b %d, %Y')}" if vaccine.get('booster_due') else ""
                story.append(Paragraph(
                    f"<b>{vaccine['name']}</b> ({date_str}){booster_str}",
                    styles['Normal']
                ))
                story.append(Spacer(1, 8))
            story.append(Spacer(1, 12))
        
        notes = EmergencyNotesService.get(user_id)
        if notes:
            story.append(Paragraph("Emergency Information", styles['Heading2']))
            if notes.get('blood_type'):
                story.append(Paragraph(f"Blood Type: {notes['blood_type']}", styles['Normal']))
            if notes.get('allergies'):
                story.append(Paragraph("Allergies:", styles['Heading3']))
                story.append(Paragraph(notes['allergies'], styles['Normal']))
            if notes.get('medical_conditions'):
                story.append(Paragraph("Medical Conditions:", styles['Heading3']))
                story.append(Paragraph(notes['medical_conditions'], styles['Normal']))
            if notes.get('emergency_contacts'):
                story.append(Paragraph("Emergency Contacts:", styles['Heading3']))
                story.append(Paragraph(notes['emergency_contacts'], styles['Normal']))
        
        PDFExportService._add_footer(story)
        
        doc.build(story)
        buffer.seek(0)
        return buffer

    @staticmethod
    def generate_medication_list(user_id):
        """Generate medication list PDF"""
        buffer = BytesIO()
        doc = SimpleDocTemplate(buffer, pagesize=letter)
        styles = getSampleStyleSheet()
        story = []
        
        user = UserService.get_by_id(user_id)
        
        PDFExportService._add_header(story, "Medication List", user)
        
        meds = MedicationService.get_all(user_id)
        for med in meds:
            story.append(Paragraph(
                f"<b>{med['name']}</b> ({med['dosage']})",
                styles['Heading3']
            ))
            story.append(Paragraph(
                f"Frequency: {med['frequency']}",
                styles['Normal']
            ))
            if med.get('times'):
                story.append(Paragraph(
                    f"Times: {', '.join(med['times'])}",
                    styles['Normal']
                ))
            if med.get('notes'):
                story.append(Paragraph(
                    f"Notes: {med['notes']}",
                    styles['Normal']
                ))
            story.append(Spacer(1, 12))
        
        PDFExportService._add_footer(story)
        
        doc.build(story)
        buffer.seek(0)
        return buffer

    @staticmethod
    def generate_vaccine_record(user_id):
        """Generate vaccine record PDF"""
        buffer = BytesIO()
        doc = SimpleDocTemplate(buffer, pagesize=letter)
        styles = getSampleStyleSheet()
        story = []
        
        user = UserService.get_by_id(user_id)
        
        PDFExportService._add_header(story, "Vaccination Record", user)
        
        vaccines = VaccineService.get_all(user_id)
        for vax in vaccines:
            date_str = vax['date'].strftime('%b %d, %Y') if vax.get('date') else 'No date'
            story.append(Paragraph(
                f"<b>{vax['name']}</b>",
                styles['Heading3']
            ))
            story.append(Paragraph(
                f"Date administered: {date_str}",
                styles['Normal']
            ))
            if vax.get('booster_due'):
                story.append(Paragraph(
                    f"Booster due: {vax['booster_due'].strftime('%b %d, %Y')}",
                    styles['Normal']
                ))
            story.append(Spacer(1, 12))
        
        PDFExportService._add_footer(story)
        
        doc.build(story)
        buffer.seek(0)
        return buffer

    @staticmethod
    def generate_lab_report_pdf(report_data, user_data):
    
        buffer = BytesIO()
        doc = SimpleDocTemplate(buffer, pagesize=letter)
        styles = getSampleStyleSheet()
        story = []
        
        PDFExportService._add_header(story, "Lab Test Report", user_data)
        
        story.append(Paragraph(report_data.get('name', 'Lab Report'), styles['Heading2']))
        
        details = []
        if report_data.get('test_type'):
            details.append(f"<b>Test Type:</b> {report_data['test_type']}")
        if report_data.get('date'):
            details.append(f"<b>Date:</b> {report_data['date'].strftime('%B %d, %Y')}")
        
        story.append(Paragraph("<br/>".join(details), styles['Normal']))
        story.append(Spacer(1, 12))
        
        if report_data.get('notes'):
            story.append(Paragraph("Test Results and Notes:", styles['Heading3']))
            story.append(Paragraph(report_data['notes'], styles['Normal']))
            story.append(Spacer(1, 12))
        
        PDFExportService._add_footer(story)
        
        doc.build(story)
        buffer.seek(0)
        return buffer

    @staticmethod
    def generate_medical_history_pdf(history_data, user_data):
        """Generate a detailed PDF for a single medical history entry"""
        buffer = BytesIO()
        doc = SimpleDocTemplate(buffer, pagesize=letter)
        styles = getSampleStyleSheet()
        story = []
        
        PDFExportService._add_header(story, "Medical History Record", user_data)
        
        story.append(Paragraph(history_data.get('type', 'Medical Record'), styles['Heading2']))
        
        details = []
        if history_data.get('date'):
            details.append(f"<b>Date:</b> {history_data['date'].strftime('%B %d, %Y')}")
        
        story.append(Paragraph("<br/>".join(details), styles['Normal']))
        story.append(Spacer(1, 12))
        
        story.append(Paragraph("<b>Details:</b>", styles['Normal']))
        story.append(Paragraph(history_data.get('details', ''), styles['Normal']))
        story.append(Spacer(1, 12))
        
        if history_data.get('notes'):
            story.append(Paragraph("<b>Additional Notes:</b>", styles['Normal']))
            story.append(Paragraph(history_data['notes'], styles['Normal']))
            story.append(Spacer(1, 12))
        
        PDFExportService._add_footer(story)
        
        doc.build(story)
        buffer.seek(0)
        return buffer

    @staticmethod
    def generate_emergency_info_pdf(user_id):
        """Generate emergency information PDF"""
        buffer = BytesIO()
        doc = SimpleDocTemplate(buffer, pagesize=letter)
        styles = getSampleStyleSheet()
        story = []
        
        user = UserService.get_by_id(user_id)
        notes = EmergencyNotesService.get(user_id)
        
        story.append(Paragraph("EMERGENCY MEDICAL INFORMATION", styles['Title']))
        story.append(Spacer(1, 12))
        story.append(Paragraph(f"Patient: {user.get('name', '')}", styles['Heading2']))
        if user.get('age') and user.get('gender'):
            story.append(Paragraph(f"{user['age']} year old {user['gender']}", styles['Heading3']))
        story.append(Spacer(1, 12))
        
        story.append(Paragraph("Critical Information", styles['Heading2']))
        
        if notes:
            if notes.get('blood_type'):
                story.append(Paragraph(
                    f"<b>Blood Type:</b> {notes['blood_type']}",
                    styles['Normal']
                ))
            
            if notes.get('allergies'):
                story.append(Paragraph(
                    "<b>Allergies:</b>",
                    styles['Heading3']
                ))
                story.append(Paragraph(
                    notes['allergies'],
                    styles['Normal']
                ))
            
            if notes.get('medical_conditions'):
                story.append(Paragraph(
                    "<b>Medical Conditions:</b>",
                    styles['Heading3']
                ))
                story.append(Paragraph(
                    notes['medical_conditions'],
                    styles['Normal']
                ))
        
        if notes and notes.get('emergency_contacts'):
            story.append(Paragraph("Emergency Contacts", styles['Heading2']))
            story.append(Paragraph(
                notes['emergency_contacts'],
                styles['Normal']
            ))
        
        story.append(Spacer(1, 24))
        story.append(Paragraph(
            "IN CASE OF EMERGENCY, PLEASE PROVIDE THIS DOCUMENT TO MEDICAL PERSONNEL",
            styles['Heading2']
        ))
        
        doc.build(story)
        buffer.seek(0)
        return buffer

# PDF Export Routes
@app.route('/export/health-summary')
@login_required
def export_health_summary():
    user_id = session['user']['_id']
    pdf_buffer = PDFExportService.generate_health_summary(user_id)
    
    return send_file(
        pdf_buffer,
        as_attachment=True,
        download_name=f"kobatela_health_summary_{datetime.now().strftime('%Y%m%d')}.pdf",
        mimetype='application/pdf'
    )

@app.route('/export/medications')
@login_required
def export_medications():
    user_id = session['user']['_id']
    pdf_buffer = PDFExportService.generate_medication_list(user_id)
    
    return send_file(
        pdf_buffer,
        as_attachment=True,
        download_name=f"medication_list_{datetime.now().strftime('%Y%m%d')}.pdf",
        mimetype='application/pdf'
    )

@app.route('/export/vaccines')
@login_required
def export_vaccines():
    user_id = session['user']['_id']
    pdf_buffer = PDFExportService.generate_vaccine_record(user_id)
    
    return send_file(
        pdf_buffer,
        as_attachment=True,
        download_name=f"vaccine_record_{datetime.now().strftime('%Y%m%d')}.pdf",
        mimetype='application/pdf'
    )

@app.route('/export/all-lab-reports')
@login_required
def export_all_lab_reports():
    """Export all lab reports as PDF"""
    user_id = session['user']['_id']
    user = UserService.get_by_id(user_id)
    reports = LabReportService.get_all(user_id)
    
    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter)
    styles = getSampleStyleSheet()
    story = []
    
    PDFExportService._add_header(story, "All Lab Reports", user)
    
    for report in reports:
        date_str = report['date'].strftime('%b %d, %Y') if report.get('date') else 'No date'
        story.append(Paragraph(
            f"<b>{report['name']}</b> ({report.get('test_type', '')}) - {date_str}",
            styles['Heading3']
        ))
        if report.get('notes'):
            story.append(Paragraph(report['notes'], styles['Normal']))
        story.append(Spacer(1, 12))
    
    PDFExportService._add_footer(story)
    doc.build(story)
    buffer.seek(0)
    
    return send_file(
        buffer,
        as_attachment=True,
        download_name=f"all_lab_reports_{datetime.now().strftime('%Y%m%d')}.pdf",
        mimetype='application/pdf'
    )

@app.route('/export/all-medical-history')
@login_required
def export_all_medical_history():
    """Export all medical history entries as PDF"""
    user_id = session['user']['_id']
    user = UserService.get_by_id(user_id)
    history = MedicalHistoryService.get_all(user_id)
    
    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter)
    styles = getSampleStyleSheet()
    story = []
    
    PDFExportService._add_header(story, "Complete Medical History", user)
    
    for entry in history:
        date_str = entry['date'].strftime('%b %d, %Y') if entry.get('date') else 'No date'
        story.append(Paragraph(
            f"<b>{entry['type']}</b> - {date_str}",
            styles['Heading3']
        ))
        story.append(Paragraph(entry['details'], styles['Normal']))
        if entry.get('notes'):
            story.append(Paragraph(f"Notes: {entry['notes']}", styles['Normal']))
        story.append(Spacer(1, 12))
    
    PDFExportService._add_footer(story)
    doc.build(story)
    buffer.seek(0)
    
    return send_file(
        buffer,
        as_attachment=True,
        download_name=f"complete_medical_history_{datetime.now().strftime('%Y%m%d')}.pdf",
        mimetype='application/pdf'
    )

# File Download Routes
@app.route('/download/medical-history/<entry_id>')
@login_required
def download_medical_history_attachment(entry_id):
    user_id = session['user']['_id']
    entry = MedicalHistoryService.get_by_id(entry_id, user_id)
    
    if not entry or not entry.get('filename'):
        flash('File not found', 'error')
        return redirect(url_for('medical_history_list'))
    
    stored = find_upload('medical_history', entry['filename'])
    
    if not stored:
        flash('File no longer available', 'error')
        return redirect(url_for('medical_history_list'))
    
    return send_upload(
        stored,
        as_attachment=True,
        download_name=os.path.basename(entry['filename'])
    )

@app.route('/download/lab-report/<report_id>')
@login_required
def download_lab_report(report_id):
    user_id = session['user']['_id']
    report = LabReportService.get_by_id(report_id, user_id)
    
    if not report or not report.get('filename'):
        flash('Report not found', 'error')
        return redirect(url_for('lab_reports_list'))
    
    stored = find_upload('lab_reports', report['filename'])
    
    if not stored:
        flash('Report file no longer available', 'error')
        return redirect(url_for('lab_reports_list'))
    
    return send_upload(
        stored,
        as_attachment=True,
        download_name=f"lab_report_{report['name']}_{report['date'].strftime('%Y%m%d') if report.get('date') else 'nodate'}.{report['filename'].split('.')[-1]}"
    )

@app.route('/download/vaccine/<vaccine_id>')
@login_required
def download_vaccine_attachment(vaccine_id):
    user_id = session['user']['_id']
    vaccine = VaccineService.get_by_id(vaccine_id, user_id)
    
    if not vaccine or not vaccine.get('attachment'):
        flash('File not found', 'error')
        return redirect(url_for('vaccines_list'))
    
    stored = find_upload('vaccines', vaccine['attachment'])
    
    if not stored:
        flash('File no longer available', 'error')
        return redirect(url_for('vaccines_list'))
    
    return send_upload(
        stored,
        as_attachment=True,
        download_name=os.path.basename(vaccine['attachment'])
    )

@app.route('/view/vaccine/<vaccine_id>')
@login_required
def view_vaccine_attachment(vaccine_id):
    user_id = session['user']['_id']
    vaccine = VaccineService.get_by_id(vaccine_id, user_id)
    
    if not vaccine or not vaccine.get('attachment'):
        flash('File not found', 'error')
        return redirect(url_for('vaccines_list'))
    
    stored = find_upload('vaccines', vaccine['attachment'])
    
    if not stored:
        flash('File no longer available', 'error')
        return redirect(url_for('vaccines_list'))
    
    return send_upload(stored)

@app.route('/view/lab-report/<report_id>')
@login_required
def view_lab_report_attachment(report_id):
    user_id = session['user']['_id']
    report = LabReportService.get_by_id(report_id, user_id)
    
    if not report or not report.get('filename'):
        flash('File not found', 'error')
        return redirect(url_for('lab_reports_list'))
    
    stored = find_upload('lab_reports', report['filename'])
    
    if not stored:
        flash('File no longer available', 'error')
        return redirect(url_for('lab_reports_list'))
    
    file_ext = report['filename'].split('.')[-1].lower()
    
    if file_ext in ['png', 'jpg', 'jpeg', 'pdf']:
        return send_upload(stored)
    else:
        return send_upload(
            stored,
            as_attachment=True,
            download_name=os.path.basename(report['filename'])
        )

@app.route('/download/medication/<med_id>')
@login_required
def download_medication_attachment(med_id):
    user_id = session['user']['_id']
    medication = MedicationService.get_by_id(med_id, user_id)
    
    if not medication or not medication.get('attachment'):
        flash('File not found', 'error')
        return redirect(url_for('medications_list'))
    
    stored = find_upload('medications', medication['attachment'])
    
    if not stored:
        flash('File no longer available', 'error')
        return redirect(url_for('medications_list'))
    
    return send_upload(
        stored,
        as_attachment=True,
        download_name=os.path.basename(medication['attachment'])
    )

@app.route('/view/medication/<med_id>')
@login_required
def view_medication_attachment(med_id):
    user_id = session['user']['_id']
    medication = MedicationService.get_by_id(med_id, user_id)
    
    if not medication or not medication.get('attachment'):
        flash('File not found', 'error')
        return redirect(url_for('medications_list'))
    
    stored = find_upload('medications', medication['attachment'])
    
    if not stored:
        flash('File no longer available', 'error')
        return redirect(url_for('medications_list'))
    file_ext = medication['attachment'].split('.')[-1].lower()
    
    if file_ext in ['png', 'jpg', 'jpeg', 'pdf']:
        return send_upload(stored)
    else:
        return send_upload(
            stored,
            as_attachment=True,
            download_name=os.path.basename(medication['attachment'])
        )

@app.route('/emergency-notes/delete-file', methods=['POST'])
@login_required
def emergency_notes_delete_file():
    user_id = session['user']['_id']
    filename = request.form.get('filename')
    
    if not filename:
        flash('No filename provided', 'error')
        return redirect(url_for('emergency_notes'))
    
    if EmergencyNotesService.delete_file(user_id, filename):
        flash('File deleted successfully', 'success')
    else:
        flash('File not found or could not be deleted', 'error')
    
    return redirect(url_for('emergency_notes'))

@app.route('/emergency-notes/share', methods=['POST'])
@login_required
def emergency_notes_share():
    user_id = session['user']['_id']
    email = request.form.get('email')
    
    if not email:
        flash('Email address is required', 'error')
        return redirect(url_for('emergency_notes'))
    
    pdf_buffer = PDFExportService.generate_emergency_info_pdf(user_id)
    pdf_buffer.seek(0)
    
    user = UserService.get_by_id(user_id)
    subject = f"Emergency Medical Information for {user.get('name', '')}"
    body = f"""Please find attached the emergency medical information for {user.get('name', '')}.

This information should be used in case of emergency by medical personnel.

--
Sent via Kobatela Health"""
    
    mailto_link = f"mailto:{quote(email)}?subject={quote(subject)}&body={quote(body)}"
    
    flash(f'Click to share your emergency info with {email}', 'success')
    return render_template('emergency_notes/view.html', 
                         notes=EmergencyNotesService.get(user_id),
                         mailto_link=mailto_link)

@app.route('/emergency-notes', methods=['GET', 'POST'])
@login_required
def emergency_notes():
    user_id = session['user']['_id']
    notes = EmergencyNotesService.get(user_id)
    
    if request.method == 'POST':
        files = []
        if 'files' in request.files:
            for file in request.files.getlist('files'):
                if file and allowed_file(file.filename):
                    saved = save_upload(file, 'emergency')
                    if saved:
                        files.append(saved)
        
        EmergencyNotesService.create_or_update(user_id, request.form, files)
        flash('Emergency information updated successfully', 'success')
        return redirect(url_for('emergency_notes'))
    
    return render_template('emergency_notes/view.html', notes=notes)

@app.route('/emergency-notes/file/<filename>')
@login_required
def view_emergency_file(filename):
    notes = EmergencyNotesService.get(session['user']['_id'])
    if not notes or filename not in notes.get('files', []):
        flash('File not found', 'error')
        return redirect(url_for('emergency_notes'))
    
    stored = find_upload('emergency', secure_filename(filename))
    if not stored:
        flash('File no longer available', 'error')
        return redirect(url_for('emergency_notes'))
    return send_upload(stored)

@app.route('/export/emergency-info')
@login_required
def export_emergency_info():
    user_id = session['user']['_id']
    pdf_buffer = PDFExportService.generate_emergency_info_pdf(user_id)
    
    return send_file(
        pdf_buffer,
        as_attachment=True,
        download_name=f"emergency_info_{datetime.now().strftime('%Y%m%d')}.pdf",
        mimetype='application/pdf'
    )

SHAREABLE_SECTIONS = {
    'emergency': 'Emergency info',
    'vaccines': 'Vaccines',
    'medications': 'Medications',
    'reminders': 'Reminders',
}
RELATIONSHIPS = ['Partner', 'Parent', 'Child', 'Sibling', 'Friend', 'Community health worker', 'Other']
USSD_CODE = os.getenv('USSD_CODE', '*384*1234#')
INVITE_DAYS = 7
MAX_PIN_ATTEMPTS = 3
USSD_SCREEN_LIMIT = 180

def normalize_phone(phone):
    phone = re.sub(r'[\s\-()]', '', phone or '')
    if phone.startswith('00'):
        phone = '+' + phone[2:]
    return phone if re.fullmatch(r'\+\d{9,15}', phone) else None

def first_name(user):
    return (user.get('name') or 'Your contact').split()[0]

class CareCircleService:
    @staticmethod
    def get_all(owner_id):
        return list(col_care_circle.find({
            "owner_id": ObjectId(owner_id),
            "status": {"$ne": "revoked"}
        }).sort("created_at", -1))

    @staticmethod
    def get_by_id(member_id, owner_id):
        return col_care_circle.find_one({
            "_id": ObjectId(member_id),
            "owner_id": ObjectId(owner_id)
        })

    @staticmethod
    def for_phone(phone, status):
        return list(col_care_circle.find({"phone": phone, "status": status}).sort("created_at", 1))

    @staticmethod
    def add(owner_id, name, phone, relationship, sections, nudges):
        code = f"{secrets.randbelow(10**6):06d}"
        member = {
            "owner_id": ObjectId(owner_id),
            "name": name,
            "phone": phone,
            "relationship": relationship,
            "sections": sections,
            "nudges": nudges,
            "status": "invited",
            "invite_hash": pbkdf2_sha256.hash(code),
            "invite_expires": datetime.utcnow() + timedelta(days=INVITE_DAYS),
            "failed_pins": 0,
            "created_at": datetime.utcnow()
        }
        col_care_circle.insert_one(member)
        return member, code

    @staticmethod
    def update(member_id, owner_id, sections, nudges):
        return col_care_circle.update_one(
            {"_id": ObjectId(member_id), "owner_id": ObjectId(owner_id)},
            {"$set": {"sections": sections, "nudges": nudges, "updated_at": datetime.utcnow()}}
        )

    @staticmethod
    def revoke(member_id, owner_id):
        return col_care_circle.update_one(
            {"_id": ObjectId(member_id), "owner_id": ObjectId(owner_id)},
            {"$set": {"status": "revoked", "pin_hash": None, "revoked_at": datetime.utcnow()}}
        )

    @staticmethod
    def match_invite(phone, code):
        for member in CareCircleService.for_phone(phone, "invited"):
            if member['invite_expires'] > datetime.utcnow() and pbkdf2_sha256.verify(code, member['invite_hash']):
                return member
        return None

    @staticmethod
    def accept(member, pin):
        col_care_circle.update_one(
            {"_id": member['_id']},
            {"$set": {
                "status": "active",
                "pin_hash": pbkdf2_sha256.hash(pin),
                "invite_hash": None,
                "accepted_at": datetime.utcnow()
            }}
        )

    @staticmethod
    def check_pin(member, pin):
        if member.get('locked_until') and member['locked_until'] > datetime.utcnow():
            return False
        if member.get('pin_hash') and pbkdf2_sha256.verify(pin, member['pin_hash']):
            if member.get('failed_pins'):
                col_care_circle.update_one({"_id": member['_id']}, {"$set": {"failed_pins": 0}})
            return True

        failed = member.get('failed_pins', 0) + 1
        updates = {"failed_pins": failed}
        if failed >= MAX_PIN_ATTEMPTS:
            updates = {"failed_pins": 0, "locked_until": datetime.utcnow() + timedelta(minutes=30)}
        col_care_circle.update_one({"_id": member['_id']}, {"$set": updates})
        return False

    @staticmethod
    def log(member, action, section=None):
        col_access_log.insert_one({
            "owner_id": member['owner_id'],
            "member_id": member['_id'],
            "member_name": member['name'],
            "action": action,
            "section": section,
            "channel": "ussd",
            "at": datetime.utcnow()
        })

    @staticmethod
    def activity(owner_id, limit=20):
        return list(col_access_log.find({"owner_id": ObjectId(owner_id)}).sort("at", -1).limit(limit))

def sections_from_form(form):
    return [key for key in SHAREABLE_SECTIONS if form.get(f'section_{key}')]

@app.route('/care-circle')
@login_required
def care_circle():
    user_id = session['user']['_id']
    return render_template('care_circle/list.html',
        members=CareCircleService.get_all(user_id),
        activity=CareCircleService.activity(user_id),
        sections=SHAREABLE_SECTIONS,
        relationships=RELATIONSHIPS,
        ussd_code=USSD_CODE
    )

@app.route('/care-circle/add', methods=['POST'])
@login_required
def care_circle_add():
    user_id = session['user']['_id']
    name = request.form.get('name', '').strip()
    phone = normalize_phone(request.form.get('phone'))
    sections = sections_from_form(request.form)

    if not name or not phone:
        flash('Enter a name and a phone number with country code, for example +243812345678', 'error')
        return redirect(url_for('care_circle'))
    if not sections:
        flash('Choose at least one section to share', 'error')
        return redirect(url_for('care_circle'))
    if col_care_circle.find_one({"owner_id": ObjectId(user_id), "phone": phone, "status": {"$ne": "revoked"}}):
        flash('This number is already in your care circle', 'error')
        return redirect(url_for('care_circle'))

    member, code = CareCircleService.add(
        user_id, name, phone,
        request.form.get('relationship', 'Other'),
        sections,
        bool(request.form.get('nudges'))
    )
    if in_demo():
        flash(f'This is the demo account, so no SMS was sent. {name} would get the code {code}', 'success')
        return redirect(url_for('care_circle'))

    owner = UserService.get_by_id(user_id)
    send_sms(phone, f"{first_name(owner)} added you to their Kobatela care circle. "
                    f"Dial {USSD_CODE}, choose 1 and enter code {code}. The code expires in {INVITE_DAYS} days.")
    flash(f'Invitation sent to {name}. If the SMS does not arrive, give them this code: {code}', 'success')
    return redirect(url_for('care_circle'))

@app.route('/care-circle/<member_id>/update', methods=['POST'])
@login_required
def care_circle_update(member_id):
    user_id = session['user']['_id']
    sections = sections_from_form(request.form)
    if not sections:
        flash('Choose at least one section, or remove this person instead', 'error')
        return redirect(url_for('care_circle'))

    CareCircleService.update(member_id, user_id, sections, bool(request.form.get('nudges')))
    flash('Sharing updated', 'success')
    return redirect(url_for('care_circle'))

@app.route('/care-circle/<member_id>/revoke', methods=['POST'])
@login_required
def care_circle_revoke(member_id):
    user_id = session['user']['_id']
    if CareCircleService.revoke(member_id, user_id).modified_count:
        flash('Access removed', 'success')
    else:
        flash('Person not found', 'error')
    return redirect(url_for('care_circle'))

def ussd_screen(title, lines, prefix="END", footer=None):
    limit = USSD_SCREEN_LIMIT - (len(footer) + 1 if footer else 0)
    body = title
    for line in lines:
        if len(body) + len(line) + 1 > limit:
            break
        body += "\n" + line
    if footer:
        body += "\n" + footer
    return f"{prefix} {body}"

def due_reminders(owner_id):
    now = datetime.utcnow()
    return list(col_reminders.find({
        "user_id": owner_id,
        "due_date": {"$gte": now - timedelta(days=30), "$lte": now + timedelta(days=7)}
    }).sort("due_date", 1).limit(3))

def ussd_section(member, owner, section):
    owner_id = owner['_id']
    name = first_name(owner)

    if section == 'emergency':
        notes = col_emergency_notes.find_one({"user_id": owner_id}) or {}
        return ussd_screen(f"{name}: emergency info", [
            f"Blood type: {notes.get('blood_type') or 'not set'}",
            f"Allergies: {notes.get('allergies') or 'none listed'}",
            f"Conditions: {notes.get('medical_conditions') or 'none listed'}",
        ])

    if section == 'vaccines':
        vaccines = list(col_vaccines.find({"user_id": owner_id, "booster_due": {"$ne": None}}).sort("booster_due", 1).limit(4))
        lines = [
            f"{v['name']}: {v['booster_due'].strftime('%d %b %Y')}{' OVERDUE' if v['booster_due'] < datetime.utcnow() else ''}"
            for v in vaccines
        ]
        return ussd_screen(f"{name}: boosters due", lines or ["No boosters due"])

    if section == 'medications':
        meds = list(col_medications.find({"user_id": owner_id}).sort("created_at", -1).limit(4))
        lines = [f"{m['name']} {m.get('dosage') or ''}, {m.get('frequency') or ''}".strip(', ') for m in meds]
        return ussd_screen(f"{name}: medications", lines or ["No medications listed"])

    reminders = due_reminders(owner_id)
    if not reminders:
        return ussd_screen(f"{name}: reminders", ["Nothing due this week"])
    lines = [f"{r['title']}: {r['due_date'].strftime('%d %b')}" for r in reminders]
    return ussd_screen(f"{name}: due soon", lines, prefix="CON", footer="1. I checked in with them")

def ussd_accept(phone, steps):
    if not CareCircleService.for_phone(phone, "invited"):
        return "END There is no pending invitation for this number."
    if not steps:
        return "CON Enter the 6-digit code from your SMS"

    member = CareCircleService.match_invite(phone, steps[0])
    if not member:
        return "END That code is wrong or has expired."
    owner = UserService.get_by_id(member['owner_id'])

    if len(steps) == 1:
        return f"CON {first_name(owner)} invited you to their care circle.\nChoose a 4-digit PIN"
    pin = steps[1]
    if not re.fullmatch(r'\d{4}', pin):
        return "END Your PIN must be 4 digits. Dial again to retry."
    if len(steps) == 2:
        return "CON Enter the PIN again"
    if steps[2] != pin:
        return "END The PINs did not match. Dial again to retry."

    CareCircleService.accept(member, pin)
    CareCircleService.log(member, "joined")
    return f"END You are now in {first_name(owner)}'s care circle. Dial again and choose 2 to see what they share."

def ussd_support(phone, steps):
    members = CareCircleService.for_phone(phone, "active")
    if not members:
        return "END You are not in anyone's care circle yet."

    owners = {m['_id']: UserService.get_by_id(m['owner_id']) for m in members}
    if not steps:
        return ussd_screen("Choose a person:", [
            f"{i}. {first_name(owners[m['_id']])}" for i, m in enumerate(members, 1)
        ], prefix="CON")

    if not steps[0].isdigit() or not 1 <= int(steps[0]) <= len(members):
        return "END Invalid choice."
    member = members[int(steps[0]) - 1]
    owner = owners[member['_id']]

    if len(steps) == 1:
        return "CON Enter your PIN"
    if not CareCircleService.check_pin(member, steps[1]):
        return "END Wrong PIN, or too many attempts. Try again later."

    allowed = [key for key in SHAREABLE_SECTIONS if key in member.get('sections', [])]
    if len(steps) == 2:
        return ussd_screen(first_name(owner), [
            f"{i}. {SHAREABLE_SECTIONS[key]}" for i, key in enumerate(allowed, 1)
        ], prefix="CON")

    if not steps[2].isdigit() or not 1 <= int(steps[2]) <= len(allowed):
        return "END Invalid choice."
    section = allowed[int(steps[2]) - 1]

    if len(steps) == 3:
        CareCircleService.log(member, "viewed", section)
        return ussd_section(member, owner, section)

    if section == 'reminders' and steps[3] == '1':
        for reminder in due_reminders(owner['_id']):
            col_reminders.update_one(
                {"_id": reminder['_id']},
                {"$push": {"check_ins": {"member_id": member['_id'], "name": member['name'], "at": datetime.utcnow()}}}
            )
        CareCircleService.log(member, "checked_in", section)
        return f"END Thank you. {first_name(owner)} will see that you checked in."
    return "END Invalid choice."

@app.route('/ussd', methods=['POST'])
@csrf.exempt
def ussd():
    token = os.getenv('USSD_CALLBACK_TOKEN')
    if not token or not hmac.compare_digest(request.args.get('token', ''), token):
        abort(403)

    phone = normalize_phone(request.form.get('phoneNumber'))
    text = request.form.get('text', '')
    steps = text.split('*') if text else []

    if not phone:
        reply = "END Your number could not be read."
    elif not steps:
        reply = "CON Kobatela care circle\n1. Accept an invitation\n2. People I support"
    elif steps[0] == '1':
        reply = ussd_accept(phone, steps[1:])
    elif steps[0] == '2':
        reply = ussd_support(phone, steps[1:])
    else:
        reply = "END Invalid choice."
    return Response(reply, mimetype='text/plain')

def send_nudges():
    now = datetime.utcnow()
    sent = 0
    supporters = col_care_circle.find({"status": "active", "nudges": True})

    by_owner = {}
    for member in supporters:
        by_owner.setdefault(member['owner_id'], []).append(member)

    for owner_id, members in by_owner.items():
        owner = UserService.get_by_id(owner_id)
        if not owner or owner.get('is_demo'):
            continue

        due = []
        if any('reminders' in m['sections'] for m in members):
            due += [("reminders", r) for r in col_reminders.find({
                "user_id": owner_id,
                "due_date": {"$gte": now - timedelta(days=3), "$lte": now + timedelta(days=1)},
                "nudged_at": None
            })]
        if any('vaccines' in m['sections'] for m in members):
            due += [("vaccines", v) for v in col_vaccines.find({
                "user_id": owner_id,
                "booster_due": {"$gte": now - timedelta(days=30), "$lte": now + timedelta(days=3)},
                "nudged_at": None
            })]

        for section, item in due:
            date = item.get('due_date') or item.get('booster_due')
            message = (f"Kobatela: {first_name(owner)} has a health task due on {date.strftime('%d %b')}. "
                       f"Dial {USSD_CODE} to see it and check in with them.")
            for member in members:
                if section in member['sections'] and send_sms(member['phone'], message):
                    sent += 1
            collection = col_reminders if section == 'reminders' else col_vaccines
            collection.update_one({"_id": item['_id']}, {"$set": {"nudged_at": now}})
    return sent

@app.cli.command('send-nudges')
def send_nudges_command():
    click.echo(f"Sent {send_nudges()} nudges")

# Demo account
DEMO_EMAIL = os.getenv('DEMO_EMAIL', 'demo@kobatela.app')

def seed_demo():
    """Create the demo user, or wipe it, and fill it with made-up records."""
    today = datetime.utcnow().replace(hour=0, minute=0, second=0, microsecond=0)

    def day(offset):
        return today + timedelta(days=offset)

    profile = {
        "name": "Amani Mukendi",
        "email": DEMO_EMAIL,
        # nobody logs in with this, the demo button starts the session
        "password": pbkdf2_sha256.hash(secrets.token_urlsafe(32)),
        "age": 31,
        "gender": "female",
        "weight": 64.0,
        "avatar": None,
        "avatar_url": "",
        "role": "user",
        "is_demo": True,
        "updated_at": datetime.utcnow(),
    }
    demo = users.find_one({"email": DEMO_EMAIL})
    if demo:
        user_id = demo['_id']
        users.update_one({"_id": user_id}, {"$set": profile})
    else:
        user_id = ObjectId()
        users.insert_one({"_id": user_id, "created_at": datetime.utcnow(), **profile})

    for collection in (col_medical_history, col_medications, col_vaccines,
                       col_lab_reports, col_emergency_notes, col_reminders):
        collection.delete_many({"user_id": user_id})
    col_care_circle.delete_many({"owner_id": user_id})
    col_access_log.delete_many({"owner_id": user_id})

    def records(items):
        now = datetime.utcnow()
        return [{"user_id": user_id, "created_at": now, **item} for item in items]

    col_medical_history.insert_many(records([
        {"type": "allergy", "details": "Penicillin", "date": day(-2900),
         "notes": "Rash after a course of amoxicillin as a teenager.", "filename": None},
        {"type": "hospitalization", "details": "Typhoid fever", "date": day(-1500),
         "notes": "Five days in hospital, treated with antibiotics. Full recovery.", "filename": None},
        {"type": "condition", "details": "Malaria (uncomplicated)", "date": day(-420),
         "notes": "Positive rapid test at the health centre, three days of treatment.", "filename": None},
        {"type": "condition", "details": "High blood pressure", "date": day(-200),
         "notes": "Found at a routine check. Follow-up every three months.", "filename": None},
    ]))
    col_medications.insert_many(records([
        {"name": "Amlodipine", "dosage": "5 mg", "frequency": "daily", "times": ["08:00"],
         "notes": "For blood pressure.", "attachment": None},
        {"name": "Paracetamol", "dosage": "500 mg", "frequency": "as needed", "times": [],
         "notes": "For headaches, no more than 4 doses a day.", "attachment": None},
    ]))
    col_vaccines.insert_many(records([
        {"name": "Tetanus (Td)", "date": day(-3640), "booster_due": day(12), "attachment": None},
        {"name": "Yellow fever", "date": day(-2200), "booster_due": None, "attachment": None},
        {"name": "COVID-19", "date": day(-1100), "booster_due": None, "attachment": None},
    ]))
    col_lab_reports.insert_many(records([
        {"name": "Full blood count", "test_type": "Blood test", "date": day(-60),
         "notes": "Haemoglobin a little low, advised iron-rich food.", "filename": None},
        {"name": "Malaria rapid test", "test_type": "Rapid diagnostic test", "date": day(-420),
         "notes": "Positive.", "filename": None},
    ]))
    col_emergency_notes.insert_one({
        "user_id": user_id,
        "blood_type": "O+",
        "allergies": "Penicillin",
        "medical_conditions": "High blood pressure, takes amlodipine daily",
        "emergency_contacts": "Grace Mukendi (sister) +243 81 000 0000",
        "files": [],
        "created_at": datetime.utcnow(),
        "updated_at": datetime.utcnow(),
    })
    col_reminders.insert_many(records([
        {"type": "general", "item_id": None, "title": "Blood pressure check", "due_date": day(3),
         "notes": "Health centre, bring the blood pressure log."},
        {"type": "medication", "item_id": None, "title": "Refill amlodipine", "due_date": day(6),
         "notes": ""},
        {"type": "vaccine", "item_id": None, "title": "Tetanus booster", "due_date": day(12),
         "notes": ""},
    ]))
    return user_id

@app.cli.command('seed-demo')
def seed_demo_command():
    seed_demo()
    click.echo(f"Demo account ready ({DEMO_EMAIL})")

# Scheduled jobs. Vercel can't run the flask commands above, so its cron calls these
# instead. They only work when CRON_SECRET is set and sent as a bearer token, which
# is what Vercel does for you.
def cron_allowed():
    secret = os.getenv('CRON_SECRET')
    if not secret:
        abort(404)
    sent = request.headers.get('Authorization', '')
    if not hmac.compare_digest(sent.encode(), f"Bearer {secret}".encode()):
        abort(401)

@app.route('/api/cron/nudges')
def cron_nudges():
    cron_allowed()
    return jsonify(nudges_sent=send_nudges())

@app.route('/api/cron/reset-demo')
def cron_reset_demo():
    cron_allowed()
    seed_demo()
    return jsonify(demo="reset")


if __name__ == '__main__':
    app.run(debug=DEBUG)