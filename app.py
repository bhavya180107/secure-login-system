import os
import psycopg2
import secrets
from datetime import datetime, timedelta
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, flash, session, abort
from flask_bcrypt import Bcrypt
from database import get_db_connection, init_db

app = Flask(__name__)
# Secure secret key for session management
app.secret_key = os.urandom(24)
bcrypt = Bcrypt(app)

# Initialize database on startup
init_db()

# Custom Decorator for Admin Routes
def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if session.get('role') != 'Admin':
            abort(403)
        return f(*args, **kwargs)
    return decorated_function

def log_activity(user_id, status):
    """Helper to log login activity."""
    conn = get_db_connection()
    cursor = conn.cursor()
    ip_address = request.remote_addr
    cursor.execute('INSERT INTO login_activity (user_id, ip_address, status) VALUES (%s, %s, %s)',
                   (user_id, ip_address, status))
    conn.commit()
    conn.close()

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        email = request.form['email']
        password = request.form['password']

        # Basic input validation
        if not username or not email or not password:
            flash('All fields are required.', 'danger')
            return redirect(url_for('register'))

        password_hash = bcrypt.generate_password_hash(password).decode('utf-8')
        
        # Simple logic: the first registered user becomes the Admin
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM users")
        user_count = cursor.fetchone()[0]
        role = 'Admin' if user_count == 0 else 'User'

        try:
            # Using parameterized query to prevent SQL injection
            cursor.execute('INSERT INTO users (username, email, password_hash, role) VALUES (%s, %s, %s, %s)',
                           (username, email, password_hash, role))
            conn.commit()
            flash('Registration successful! Please log in.', 'success')
            return redirect(url_for('login'))
        except psycopg2.IntegrityError:
            flash('Username or Email already exists.', 'danger')
            return redirect(url_for('register'))
        finally:
            conn.close()

    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        conn = get_db_connection()
        cursor = conn.cursor()
        
        # Using parameterized query to prevent SQL injection
        cursor.execute('SELECT * FROM users WHERE username = %s', (username,))
        user = cursor.fetchone()

        if not user:
            conn.close()
            flash('Invalid username or password. Please try again.', 'danger')
            return render_template('login.html')

        user_id = user['id']

        # Check Brute Force Lockout
        if user['locked_until']:
            locked_until = user['locked_until']
            if isinstance(locked_until, str):
                try:
                    locked_until = datetime.strptime(locked_until, '%Y-%m-%d %H:%M:%S.%f')
                except ValueError:
                    locked_until = datetime.strptime(locked_until, '%Y-%m-%d %H:%M:%S')
            if datetime.now() < locked_until:
                conn.close()
                flash('Account is temporarily locked due to multiple failed login attempts. Try again later.', 'danger')
                return render_template('login.html')

        # Check Password
        if bcrypt.check_password_hash(user['password_hash'], password):
            # Successful Login - Reset brute force counters
            cursor.execute('UPDATE users SET failed_login_attempts = 0, locked_until = NULL WHERE id = %s', (user_id,))
            conn.commit()
            
            # Setup Session
            session['user_id'] = user_id
            session['username'] = user['username']
            session['role'] = user['role']
            log_activity(user_id, 'Success')
            
            flash('Login successful!', 'success')
            conn.close()
            return redirect(url_for('dashboard'))
        else:
            # Failed Login - Increment Brute Force Counters
            attempts = user['failed_login_attempts'] + 1
            if attempts >= 5:
                lockout_time = datetime.now() + timedelta(minutes=15)
                cursor.execute('UPDATE users SET failed_login_attempts = %s, locked_until = %s WHERE id = %s', 
                               (attempts, lockout_time, user_id))
                conn.commit()
                log_activity(user_id, 'Failed - Locked Out')
                flash('Too many failed attempts. Account locked for 15 minutes.', 'danger')
            else:
                cursor.execute('UPDATE users SET failed_login_attempts = %s WHERE id = %s', (attempts, user_id))
                conn.commit()
                log_activity(user_id, 'Failed')
                flash(f'Invalid username or password. Attempt {attempts} of 5.', 'danger')
            
            conn.close()

    return render_template('login.html')

@app.route('/forgot_password', methods=['GET', 'POST'])
def forgot_password():
    if request.method == 'POST':
        email = request.form['email']
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute('SELECT id FROM users WHERE email = %s', (email,))
        user = cursor.fetchone()
        
        if user:
            # Generate Secure Token
            token = secrets.token_urlsafe(32)
            expiry = datetime.now() + timedelta(hours=1)
            
            cursor.execute('UPDATE users SET reset_token = %s, reset_token_expiry = %s WHERE id = %s',
                           (token, expiry, user['id']))
            conn.commit()
            
            # Simulate sending email
            reset_url = url_for('reset_password', token=token, _external=True)
            print("=" * 50)
            print(f" EMAIL SIMULATION: Password Reset Requested")
            print(f" Please visit this link to reset password: \n {reset_url}")
            print("=" * 50)
            
        conn.close()
        # Always show success to prevent email enumeration
        flash('If that email exists, a password reset link has been sent. Check server console for token.', 'info')
        return redirect(url_for('login'))
        
    return render_template('forgot_password.html')

@app.route('/reset_password/<token>', methods=['GET', 'POST'])
def reset_password(token):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT id, reset_token_expiry FROM users WHERE reset_token = %s', (token,))
    user = cursor.fetchone()
    
    if not user:
        conn.close()
        flash('Invalid or expired reset token.', 'danger')
        return redirect(url_for('forgot_password'))
        
    expiry = user['reset_token_expiry']
    if isinstance(expiry, str):
        try:
            expiry = datetime.strptime(expiry, '%Y-%m-%d %H:%M:%S.%f')
        except ValueError:
            expiry = datetime.strptime(expiry, '%Y-%m-%d %H:%M:%S')
    if datetime.now() > expiry:
        conn.close()
        flash('Reset token has expired.', 'danger')
        return redirect(url_for('forgot_password'))
        
    if request.method == 'POST':
        password = request.form['password']
        password_hash = bcrypt.generate_password_hash(password).decode('utf-8')
        
        cursor.execute('UPDATE users SET password_hash = %s, reset_token = NULL, reset_token_expiry = NULL WHERE id = %s',
                       (password_hash, user['id']))
        conn.commit()
        conn.close()
        
        flash('Your password has been successfully reset. Please login.', 'success')
        return redirect(url_for('login'))
        
    conn.close()
    return render_template('reset_password.html', token=token)

@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        flash('Please log in to access the dashboard.', 'warning')
        return redirect(url_for('login'))
    
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT login_time, ip_address, status FROM login_activity WHERE user_id = %s ORDER BY login_time DESC LIMIT 5', 
                   (session['user_id'],))
    activities = cursor.fetchall()
    
    # Check for suspicious IP
    suspicious = False
    if len(activities) > 1:
        latest_ip = activities[0]['ip_address']
        previous_ip = activities[1]['ip_address']
        if latest_ip != previous_ip:
            suspicious = True
            
    conn.close()
    return render_template('dashboard.html', username=session['username'], role=session.get('role'), activities=activities, suspicious=suspicious)

@app.route('/admin')
@admin_required
def admin_dashboard():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT id, username, email, role, locked_until FROM users')
    users = cursor.fetchall()
    
    cursor.execute('''
        SELECT login_activity.login_time, login_activity.ip_address, login_activity.status, users.username 
        FROM login_activity 
        JOIN users ON login_activity.user_id = users.id 
        ORDER BY login_activity.login_time DESC LIMIT 20
    ''')
    activities = cursor.fetchall()
    conn.close()
    
    return render_template('admin_dashboard.html', users=users, activities=activities)

@app.route('/admin/delete_user/<int:id>', methods=['POST'])
@admin_required
def delete_user(id):
    if session['user_id'] == id:
        flash('You cannot delete your own admin account.', 'danger')
        return redirect(url_for('admin_dashboard'))
        
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('DELETE FROM users WHERE id = %s', (id,))
    cursor.execute('DELETE FROM login_activity WHERE user_id = %s', (id,))
    conn.commit()
    conn.close()
    
    flash('User logically deleted.', 'success')
    return redirect(url_for('admin_dashboard'))

@app.route('/logout')
def logout():
    session.clear()
    flash('You have been logged out.', 'info')
    return redirect(url_for('login'))

if __name__ == '__main__':
    app.run(debug=True, port=5000)
