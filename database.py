import psycopg2
from psycopg2.extras import RealDictCursor
import os

DATABASE_URL = 'postgresql://neondb_owner:npg_0wYZHolhvXe4@ep-mute-leaf-anzpyt5r.c-6.us-east-1.aws.neon.tech/neondb?sslmode=require'

def get_db_connection():
    conn = psycopg2.connect(DATABASE_URL, cursor_factory=RealDictCursor)
    return conn

def init_db():
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Create users table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id SERIAL PRIMARY KEY,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT DEFAULT 'User',
            failed_login_attempts INTEGER DEFAULT 0,
            locked_until TIMESTAMP DEFAULT NULL,
            reset_token TEXT DEFAULT NULL,
            reset_token_expiry TIMESTAMP DEFAULT NULL
        )
    ''')

    # Create login_activity table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS login_activity (
            id SERIAL PRIMARY KEY,
            user_id INTEGER,
            login_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            ip_address TEXT,
            status TEXT,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        )
    ''')
    
    conn.commit()
    conn.close()
    print("Database initialized successfully.")

if __name__ == '__main__':
    init_db()
