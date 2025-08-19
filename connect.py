"""
Campus Connect - Single-file Streamlit app
Features:
- Register / Login / Logout (SQLite + PBKDF2 password hashing)
- Profile edit
- Feed: create / view posts
- Events: create / view events
- Messaging: send simple messages to another user
- Resources: upload / list files
- Search users and posts
- Admin panel (promote users, delete posts)

How to run:
1. pip install streamlit
2. streamlit run campus_connect_streamlit_app.py

This is a simple local demo app. For production: add HTTPS, email verification, stronger auth, and hosted DB.
"""

import streamlit as st
import sqlite3
import hashlib
import os
import binascii
from datetime import datetime
from pathlib import Path

# ------------------------
# Configuration & Styling
# ------------------------
APP_TITLE = "Campus Connect"
DB_PATH = "campus_connect.db"
UPLOAD_DIR = "uploads"
Path(UPLOAD_DIR).mkdir(exist_ok=True)

st.set_page_config(page_title=APP_TITLE, layout="wide")

# Custom CSS for look and feel
st.markdown(
    """
    <style>
    /* Layout */
    .header{display:flex;align-items:center;gap:20px}
    .brand{font-size:30px;font-weight:800;background:linear-gradient(90deg,#4facfe,#00f2fe);-webkit-background-clip:text;color:transparent}
    .sub{color:#666;margin-top:-6px}
    .card{background:linear-gradient(180deg, rgba(255,255,255,0.9), rgba(250,250,250,0.85));padding:16px;border-radius:12px;box-shadow:0 6px 18px rgba(20,20,60,0.08);margin-bottom:16px}
    .btn{background:#4facfe;padding:8px 14px;border-radius:8px;color:white;text-decoration:none}
    .muted{color:#888;font-size:13px}
    .small{font-size:13px;color:#444}
    .post-title{font-weight:700;font-size:18px}
    .event-date{font-weight:600;color:#0b6efd}
    </style>
    """,
    unsafe_allow_html=True,
)

# Top header
st.markdown(
    """
    <div class='header'>
      <div>
        <div class='brand'>Campus Connect</div>
        <div class='sub'>A lightweight campus community hub — local demo</div>
      </div>
    </div>
    <br>
    """,
    unsafe_allow_html=True,
)

# ------------------------
# Database utilities
# ------------------------

def get_connection():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_connection()
    cur = conn.cursor()
    # users table
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE,
            email TEXT UNIQUE,
            fullname TEXT,
            password_hash TEXT,
            salt TEXT,
            is_admin INTEGER DEFAULT 0,
            security_answer_hash TEXT,
            bio TEXT,
            created_at TEXT
        )
        """
    )
    # posts
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS posts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            title TEXT,
            content TEXT,
            created_at TEXT,
            visibility TEXT DEFAULT 'campus',
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
        """
    )
    # events
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT,
            description TEXT,
            date TEXT,
            created_by INTEGER,
            created_at TEXT
        )
        """
    )
    # messages
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sender_id INTEGER,
            receiver_id INTEGER,
            content TEXT,
            created_at TEXT
        )
        """
    )
    # resources
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS resources (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            filename TEXT,
            filepath TEXT,
            uploaded_at TEXT
        )
        """
    )
    conn.commit()

    # ensure there is an admin user (default)
    cur.execute("SELECT COUNT(*) as c FROM users")
    count = cur.fetchone()[0]
    if count == 0:
        # create default admin: admin@campus / password: admin123
        salt, ph = hash_password("admin123")
        now = datetime.utcnow().isoformat()
        cur.execute(
            "INSERT INTO users (username,email,fullname,password_hash,salt,is_admin,created_at) VALUES (?,?,?,?,?,?,?)",
            ("admin", "admin@campus.local", "Campus Admin", ph, salt, 1, now),
        )
        conn.commit()
    conn.close()


# ------------------------
# Security helpers
# ------------------------

def hash_password(password: str, salt: bytes = None):
    """Return (salt_hex, hash_hex). Use PBKDF2-HMAC-SHA256."""
    if salt is None:
        salt = os.urandom(16)
    elif isinstance(salt, str):
        salt = binascii.unhexlify(salt)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 150000)
    return binascii.hexlify(salt).decode(), binascii.hexlify(dk).decode()


def verify_password(stored_salt_hex, stored_hash_hex, provided_password):
    salt = binascii.unhexlify(stored_salt_hex)
    _, newhash = hash_password(provided_password, salt)
    return newhash == stored_hash_hex


# ------------------------
# DB operations
# ------------------------

def create_user(username, email, fullname, password, security_answer=""):
    conn = get_connection()
    cur = conn.cursor()
    salt, ph = hash_password(password)
    sa_salt, sa_hash = hash_password(security_answer or "na")
    now = datetime.utcnow().isoformat()
    try:
        cur.execute(
            "INSERT INTO users (username,email,fullname,password_hash,salt,security_answer_hash,created_at) VALUES (?,?,?,?,?,?,?)",
            (username, email, fullname, ph, salt, sa_hash, now),
        )
        conn.commit()
        return True, "Registered successfully"
    except sqlite3.IntegrityError as e:
        return False, f"Integrity error: {e}"
    finally:
        conn.close()


def get_user_by_email_or_username(identifier):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE email=? OR username=?", (identifier, identifier))
    row = cur.fetchone()
    conn.close()
    return row


def get_user_by_id(uid):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE id=?", (uid,))
    row = cur.fetchone()
    conn.close()
    return row


def create_post(user_id, title, content, visibility="campus"):
    conn = get_connection()
    cur = conn.cursor()
    now = datetime.utcnow().isoformat()
    cur.execute(
        "INSERT INTO posts (user_id,title,content,created_at,visibility) VALUES (?,?,?,?,?)",
        (user_id, title, content, now, visibility),
    )
    conn.commit()
    conn.close()


def fetch_posts(limit=50):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        "SELECT posts.*, users.username, users.fullname FROM posts LEFT JOIN users ON posts.user_id=users.id ORDER BY posts.created_at DESC LIMIT ?",
        (limit,),
    )
    rows = cur.fetchall()
    conn.close()
    return rows


def create_event(title, description, date_str, created_by):
    conn = get_connection()
    cur = conn.cursor()
    now = datetime.utcnow().isoformat()
    cur.execute(
        "INSERT INTO events (title,description,date,created_by,created_at) VALUES (?,?,?,?,?)",
        (title, description, date_str, created_by, now),
    )
    conn.commit()
    conn.close()


def fetch_events():
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT events.*, users.username FROM events LEFT JOIN users ON events.created_by=users.id ORDER BY events.date ASC")
    rows = cur.fetchall()
    conn.close()
    return rows


def send_message(sender_id, receiver_id, content):
    conn = get_connection()
    cur = conn.cursor()
    now = datetime.utcnow().isoformat()
    cur.execute(
        "INSERT INTO messages (sender_id,receiver_id,content,created_at) VALUES (?,?,?,?)",
        (sender_id, receiver_id, content, now),
    )
    conn.commit()
    conn.close()


def fetch_messages_for_user(user_id):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        "SELECT m.*, s.username as sender_name, r.username as receiver_name FROM messages m LEFT JOIN users s ON m.sender_id=s.id LEFT JOIN users r ON m.receiver_id=r.id WHERE m.sender_id=? OR m.receiver_id=? ORDER BY created_at DESC",
        (user_id, user_id),
    )
    rows = cur.fetchall()
    conn.close()
    return rows


def upload_resource(user_id, uploaded_file):
    fname = uploaded_file.name
    timestamp = datetime.utcnow().strftime("%Y%m%d%H%M%S")
    save_name = f"{user_id}_{timestamp}_{fname}"
    path = os.path.join(UPLOAD_DIR, save_name)
    with open(path, "wb") as f:
        f.write(uploaded_file.getbuffer())
    conn = get_connection()
    cur = conn.cursor()
    now = datetime.utcnow().isoformat()
    cur.execute(
        "INSERT INTO resources (user_id,filename,filepath,uploaded_at) VALUES (?,?,?,?)",
        (user_id, fname, path, now),
    )
    conn.commit()
    conn.close()


def list_resources():
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT resources.*, users.username FROM resources LEFT JOIN users ON resources.user_id=users.id ORDER BY uploaded_at DESC")
    rows = cur.fetchall()
    conn.close()
    return rows


# ------------------------
# Session management
# ------------------------

if "user" not in st.session_state:
    st.session_state.user = None


def login_user(identifier, password):
    row = get_user_by_email_or_username(identifier)
    if not row:
        return False, "No user found"
    if verify_password(row["salt"], row["password_hash"], password):
        st.session_state.user = dict(row)
        return True, "Logged in"
    else:
        return False, "Invalid password"


def logout_user():
    st.session_state.user = None


# ------------------------
# App initialisation
# ------------------------
init_db()

# ------------------------
# Sidebar navigation
# ------------------------

menu = ["Home", "Register", "Login"]
if st.session_state.user:
    menu = ["Home", "Feed", "Create Post", "Events", "Messages", "Resources", "Profile", "Search", "Logout"]
    if st.session_state.user.get("is_admin"):
        menu.append("Admin")

choice = st.sidebar.selectbox("Navigation", menu)

# Small helper to show user card

def show_user_card(user):
    if not user:
        return
    st.markdown(f"<div class='card'><b>{user.get('fullname') or user.get('username')}</b> <span class='muted'>@{user.get('username')}</span><br><div class='small'>{user.get('bio') or 'No bio yet.'}</div></div>", unsafe_allow_html=True)

# ------------------------
# Pages
# ------------------------

if choice == "Home":
    st.subheader("Welcome to Campus Connect")
    col1, col2 = st.columns([3,1])
    with col1:
        st.markdown("<div class='card'><h3>Latest posts</h3>", unsafe_allow_html=True)
        posts = fetch_posts(100)
        if not posts:
            st.info("No posts yet. Create one after logging in!")
        for p in posts:
            st.markdown(
                f"<div class='card'><div class='post-title'>{p['title']}</div><div class='muted'>by {p['username'] or 'unknown'} · {p['created_at']}</div><div style='margin-top:8px'>{p['content']}</div></div>",
                unsafe_allow_html=True,
            )
        st.markdown("</div>", unsafe_allow_html=True)
    with col2:
        st.markdown("<div class='card'><h4>About</h4><div class='small'>A demo campus community built with Streamlit. Use Register to create an account, then explore features like posts, events, messaging and file sharing.</div></div>", unsafe_allow_html=True)
        if st.session_state.user:
            show_user_card(st.session_state.user)

elif choice == "Register":
    st.subheader("Create an account")
    with st.form("register_form"):
        username = st.text_input("Username")
        email = st.text_input("Email")
        fullname = st.text_input("Full name")
        password = st.text_input("Password", type="password")
        confirm = st.text_input("Confirm Password", type="password")
        security = st.text_input("Security answer (for password reset)")
        submitted = st.form_submit_button("Register")
        if submitted:
            if password != confirm:
                st.error("Passwords do not match")
            elif not username or not email or not password:
                st.error("Please fill all required fields")
            else:
                ok, msg = create_user(username.strip(), email.strip(), fullname.strip(), password, security.strip())
                if ok:
                    st.success(msg + " — you can now login.")
                else:
                    st.error(msg)

elif choice == "Login":
    st.subheader("Login")
    with st.form("login_form"):
        identifier = st.text_input("Email or Username")
        password = st.text_input("Password", type="password")
        submitted = st.form_submit_button("Login")
        if submitted:
            ok, msg = login_user(identifier.strip(), password)
            if ok:
                st.success(msg)
                st.experimental_rerun()
            else:
                st.error(msg)

elif choice == "Feed":
    if not st.session_state.user:
        st.warning("Please login to see your feed")
    else:
        st.subheader("Campus Feed")
        posts = fetch_posts(200)
        for p in posts:
            st.markdown(
                f"<div class='card'><div class='post-title'>{p['title']}</div><div class='muted'>by {p['username'] or 'unknown'} · {p['created_at']}</div><div style='margin-top:8px'>{p['content']}</div></div>",
                unsafe_allow_html=True,
            )

elif choice == "Create Post":
    if not st.session_state.user:
        st.warning("Login first")
    else:
        st.subheader("Create a post")
        with st.form("post_form"):
            title = st.text_input("Title")
            content = st.text_area("Content")
            visibility = st.selectbox("Visibility", ["campus", "public"])
            submitted = st.form_submit_button("Publish")
            if submitted:
                if not title or not content:
                    st.error("Please add title and content")
                else:
                    create_post(st.session_state.user['id'], title, content, visibility)
                    st.success("Post published")

elif choice == "Events":
    st.subheader("Campus Events")
    cols = st.columns(2)
    events = fetch_events()
    with cols[0]:
        st.write("Upcoming Events")
        if not events:
            st.info("No events yet")
        for e in events:
            st.markdown(
                f"<div class='card'><div class='post-title'>{e['title']}</div><div class='muted'>on <span class='event-date'>{e['date']}</span> · created by {e['username'] or 'unknown'}</div><div style='margin-top:8px'>{e['description']}</div></div>",
                unsafe_allow_html=True,
            )
    with cols[1]:
        if st.session_state.user:
            st.write("Create Event")
            with st.form("event_form"):
                title = st.text_input("Event title")
                desc = st.text_area("Description")
                date = st.date_input("Date")
                submitted = st.form_submit_button("Create Event")
                if submitted:
                    create_event(title, desc, date.isoformat(), st.session_state.user['id'])
                    st.success("Event created")
        else:
            st.info("Login to create events")

elif choice == "Messages":
    if not st.session_state.user:
        st.warning("Login to see messages")
    else:
        st.subheader("Messages")
        msgs = fetch_messages_for_user(st.session_state.user['id'])
        if msgs:
            for m in msgs:
                dir_label = "To" if m['sender_id'] == st.session_state.user['id'] else "From"
                name = m['receiver_name'] if dir_label == "To" else m['sender_name']
                st.markdown(f"<div class='card'><b>{dir_label} {name}</b> <div class='muted'>{m['created_at']}</div><div style='margin-top:8px'>{m['content']}</div></div>", unsafe_allow_html=True)
        else:
            st.info("No messages yet")
        st.markdown("---")
        st.write("Send a message")
        users_conn = get_connection()
        cur = users_conn.cursor()
        cur.execute("SELECT id,username FROM users WHERE id != ?", (st.session_state.user['id'],))
        other_users = cur.fetchall()
        users_conn.close()
        if other_users:
            opts = {u['username']: u['id'] for u in other_users}
            to_user = st.selectbox("Send to", list(opts.keys()))
            text = st.text_area("Message")
            if st.button("Send"):
                receiver_id = opts[to_user]
                send_message(st.session_state.user['id'], receiver_id, text)
                st.success("Message sent")
        else:
            st.info("No other users to message yet")

elif choice == "Resources":
    st.subheader("Shared Resources")
    rows = list_resources()
    for r in rows:
        st.markdown(f"<div class='card'><b>{r['filename']}</b> <div class='muted'>uploaded by {r['username']} · {r['uploaded_at']}</div></div>", unsafe_allow_html=True)
    st.markdown("---")
    if st.session_state.user:
        uploaded_file = st.file_uploader("Upload a resource (pdf, docx, ppt, image)")
        if uploaded_file is not None:
            upload_resource(st.session_state.user['id'], uploaded_file)
            st.success("Uploaded")

elif choice == "Profile":
    if not st.session_state.user:
        st.warning("Login to view profile")
    else:
        st.subheader("Your profile")
        user = get_user_by_id(st.session_state.user['id'])
        st.text_input("Username", value=user['username'], disabled=True)
        new_full = st.text_input("Full name", value=user['fullname'] or "")
        new_bio = st.text_area("Bio", value=user['bio'] or "")
        if st.button("Save profile"):
            conn = get_connection()
            cur = conn.cursor()
            cur.execute("UPDATE users SET fullname=?, bio=? WHERE id=?", (new_full, new_bio, user['id']))
            conn.commit()
            conn.close()
            st.success("Profile updated")
            # refresh session
            st.session_state.user = dict(get_user_by_id(user['id']))

elif choice == "Search":
    st.subheader("Search users & posts")
    q = st.text_input("Search term")
    if q:
        conn = get_connection()
        cur = conn.cursor()
        cur.execute("SELECT id,username,fullname FROM users WHERE username LIKE ? OR fullname LIKE ?", (f"%{q}%", f"%{q}%"))
        users = cur.fetchall()
        st.write("Users")
        for u in users:
            st.markdown(f"<div class='card'><b>{u['fullname']}</b> <div class='muted'>@{u['username']}</div></div>", unsafe_allow_html=True)
        cur.execute("SELECT posts.*, users.username FROM posts LEFT JOIN users ON posts.user_id=users.id WHERE posts.title LIKE ? OR posts.content LIKE ? ORDER BY posts.created_at DESC", (f"%{q}%", f"%{q}%"))
        posts = cur.fetchall()
        st.write("Posts")
        for p in posts:
            st.markdown(f"<div class='card'><div class='post-title'>{p['title']}</div><div class='muted'>by {p['username']} · {p['created_at']}</div><div style='margin-top:8px'>{p['content']}</div></div>", unsafe_allow_html=True)

elif choice == "Admin":
    if not st.session_state.user or not st.session_state.user.get("is_admin"):
        st.warning("Admin access only")
    else:
        st.subheader("Admin Panel")
        st.write("Promote user to admin")
        conn = get_connection()
        cur = conn.cursor()
        cur.execute("SELECT id,username,is_admin FROM users")
        all_users = cur.fetchall()
        users_map = {u['username']: (u['id'], u['is_admin']) for u in all_users}
        sel = st.selectbox("Choose user", list(users_map.keys()))
        uid, is_admin_flag = users_map[sel]
        if st.button("Toggle Admin"):
            cur.execute("UPDATE users SET is_admin = ? WHERE id=?", (0 if is_admin_flag else 1, uid))
            conn.commit()
            st.success("Toggled admin")
        st.markdown("---")
        st.write("All posts (delete)")
        cur.execute("SELECT posts.id, posts.title, users.username FROM posts LEFT JOIN users ON posts.user_id=users.id ORDER BY posts.created_at DESC")
        posts_all = cur.fetchall()
        for p in posts_all:
            cols = st.columns([8,1])
            cols[0].markdown(f"**{p['title']}** · by {p['username']}")
            if cols[1].button(f"Delete_{p['id']}"):
                cur.execute("DELETE FROM posts WHERE id=?", (p['id'],))
                conn.commit()
                st.experimental_rerun()
        conn.close()

elif choice == "Logout":
    if st.session_state.user:
        logout_user()
        st.success("Logged out")
        st.experimental_rerun()
    else:
        st.info("You are not logged in")

# Footer
st.markdown("<br><div class='muted'>Built with ❤️ — demo only. For production add email verification, HTTPS, robust auth and DB hosting.</div>", unsafe_allow_html=True)
