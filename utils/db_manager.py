#!/usr/bin/env python3
"""
utils/db_manager.py

Simple MySQL DB manager for the SecureChat assignment.

Provides:
- init_database(): creates database (if missing) and schema from sql/schema.sql
- get_connection(): obtain a new connection using .env values
- close_connection(conn): close safely
- helper functions: register_user, get_user_by_username

Requires:
  - python-dotenv
  - mysql-connector-python
"""

import os
from pathlib import Path
from dotenv import load_dotenv
import mysql.connector
from mysql.connector import errorcode
import hashlib
import binascii
from datetime import datetime

# load .env from repo root
ROOT = Path(__file__).resolve().parents[1]
env_path = ROOT / ".env"
if env_path.exists():
    load_dotenv(dotenv_path=env_path)
else:
    # fall back to environment variables if .env missing
    pass

MYSQL_HOST = os.getenv("MYSQL_HOST", "127.0.0.1")
MYSQL_USER = os.getenv("MYSQL_USER", "root")
MYSQL_PASSWORD = os.getenv("MYSQL_PASSWORD", "")
MYSQL_DATABASE = os.getenv("MYSQL_DATABASE", "securechat")
MYSQL_PORT = int(os.getenv("MYSQL_PORT", "3306"))

SCHEMA_SQL_PATH = ROOT / "sql" / "schema.sql"


def get_connection(database: str = None):
    """Return a new mysql.connector connection. Provide `database` or default from .env."""
    cfg = {
        "host": MYSQL_HOST,
        "user": MYSQL_USER,
        "password": MYSQL_PASSWORD,
        "port": MYSQL_PORT,
        "autocommit": False,
    }
    if database:
        cfg["database"] = database
    else:
        cfg["database"] = MYSQL_DATABASE
    conn = mysql.connector.connect(**cfg)
    return conn


def close_connection(conn):
    try:
        if conn.is_connected():
            conn.close()
    except Exception:
        pass


def init_database():
    """
    Create the target database if it doesn't exist, and run sql/schema.sql to create tables.
    """
    print(f"Initializing database `{MYSQL_DATABASE}` on {MYSQL_HOST}:{MYSQL_PORT} as {MYSQL_USER}...")
    # connect without database to create it if necessary
    try:
        admin_conn = get_connection(database=None)
    except mysql.connector.Error as e:
        # Try connecting without specifying database field (some connectors require omission)
        try:
            cfg = {"host": MYSQL_HOST, "user": MYSQL_USER, "password": MYSQL_PASSWORD, "port": MYSQL_PORT}
            admin_conn = mysql.connector.connect(**cfg)
        except Exception as ex:
            raise RuntimeError(f"Failed to connect to MySQL server: {ex}") from ex

    try:
        cursor = admin_conn.cursor()
        cursor.execute(f"CREATE DATABASE IF NOT EXISTS `{MYSQL_DATABASE}` DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;")
        admin_conn.commit()
        cursor.close()
        close_connection(admin_conn)
    except Exception as e:
        close_connection(admin_conn)
        raise

    # Now connect to created DB and apply schema
    conn = get_connection(database=MYSQL_DATABASE)
    try:
        cur = conn.cursor()
        sql_text = SCHEMA_SQL_PATH.read_text(encoding="utf-8")
        # Execute statements one-by-one (simple parser for ';' terminated statements)
        statements = [s.strip() for s in sql_text.split(";") if s.strip()]
        for stmt in statements:
            cur.execute(stmt + ";")
        conn.commit()
        cur.close()
        print("Database initialized and schema applied.")
    except Exception as e:
        conn.rollback()
        raise RuntimeError(f"Failed to apply schema: {e}") from e
    finally:
        close_connection(conn)


# --------------------------
# Helper user functions used later
# --------------------------
def _hash_password(salt: bytes, password: str) -> str:
    """Return hex-encoded sha256(salt || password)."""
    h = hashlib.sha256()
    h.update(salt)
    h.update(password.encode("utf-8"))
    return h.hexdigest()


def register_user(username: str, email: str, salt_hex: str, pwd_hash_hex: str) -> bool:
    """Insert a new user. Returns True on success, False if username/email exists."""
    conn = get_connection()
    try:
        cur = conn.cursor()
        # check existing username/email
        cur.execute("SELECT id FROM users WHERE username=%s OR email=%s", (username, email))
        if cur.fetchone():
            return False
        created_at = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
        cur.execute(
            "INSERT INTO users (username, email, salt, pwd_hash, created_at) VALUES (%s,%s,%s,%s,%s)",
            (username, email, salt_hex, pwd_hash_hex, created_at),
        )
        conn.commit()
        cur.close()
        return True
    except Exception:
        conn.rollback()
        raise
    finally:
        close_connection(conn)


def get_user_by_username(username: str):
    """Return dict for user or None."""
    conn = get_connection()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT id, username, email, salt, pwd_hash, created_at FROM users WHERE username=%s", (username,))
        row = cur.fetchone()
        cur.close()
        return row
    finally:
        close_connection(conn)
