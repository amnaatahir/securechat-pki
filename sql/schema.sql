-- sql/schema.sql
-- Schema for SecureChat assignment

CREATE TABLE IF NOT EXISTS users (
  id INT AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(64) NOT NULL UNIQUE,
  email VARCHAR(255) NOT NULL UNIQUE,
  salt VARCHAR(128) NOT NULL,
  pwd_hash VARCHAR(128) NOT NULL,
  created_at DATETIME NOT NULL,
  INDEX idx_username(username),
  INDEX idx_email(email)
);

CREATE TABLE IF NOT EXISTS sessions (
  id INT AUTO_INCREMENT PRIMARY KEY,
  user_id INT NOT NULL,
  session_token VARCHAR(128) NOT NULL,
  created_at DATETIME NOT NULL,
  last_active DATETIME,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS transcripts (
  id INT AUTO_INCREMENT PRIMARY KEY,
  session_id INT NOT NULL,
  seq_no INT NOT NULL,
  direction ENUM('SENT','RECV') NOT NULL,
  timestamp DATETIME NOT NULL,
  ciphertext MEDIUMBLOB NOT NULL,
  signature BLOB NOT NULL,
  peer_fingerprint VARCHAR(100) NOT NULL,
  INDEX idx_session(session_id),
  FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE
);
