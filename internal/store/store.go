package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"
)

var ErrNotFound = errors.New("session not found")

// SessionRecord stores the binding between an HTTP X-Conversation-Id and an ACP session.
type SessionRecord struct {
	ConversationID         string
	AgentName              string
	SessionID              string
	ModelName              string
	LastAssistantMessageID string
	CreatedAt              time.Time
	UpdatedAt              time.Time
}

// Store persists conversation-to-ACP-session mappings in SQLite.
type Store struct {
	db *sql.DB
}

// Open initializes the SQLite database inside dataDir.
func Open(dataDir string) (*Store, error) {
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return nil, fmt.Errorf("create data_dir %q: %w", dataDir, err)
	}
	dbPath := filepath.Join(dataDir, "acpchat.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %q: %w", dbPath, err)
	}
	// SQLite allows a single writer at a time; limiting pool size avoids lock contention.
	db.SetMaxOpenConns(1)

	if err := initSchema(db); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

func initSchema(db *sql.DB) error {
	stmts := []string{
		`PRAGMA journal_mode=WAL;`,
		`PRAGMA busy_timeout=5000;`,
		`CREATE TABLE IF NOT EXISTS sessions (
			conversation_id TEXT PRIMARY KEY,
			agent_name TEXT NOT NULL,
			session_id TEXT NOT NULL,
			model_name TEXT NOT NULL DEFAULT '',
			last_assistant_message_id TEXT NOT NULL DEFAULT '',
			created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
		);`,
	}
	for _, stmt := range stmts {
		if _, err := db.Exec(stmt); err != nil {
			return fmt.Errorf("init sqlite schema (%s): %w", stmt, err)
		}
	}
	if err := ensureColumn(db, "sessions", "last_assistant_message_id", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	return nil
}

func ensureColumn(db *sql.DB, tableName, columnName, columnDef string) error {
	rows, err := db.Query(fmt.Sprintf(`PRAGMA table_info(%s);`, tableName))
	if err != nil {
		return fmt.Errorf("inspect sqlite table %s: %w", tableName, err)
	}
	defer rows.Close()

	for rows.Next() {
		var (
			cid        int
			name       string
			colType    string
			notNull    int
			defaultVal sql.NullString
			pk         int
		)
		if err := rows.Scan(&cid, &name, &colType, &notNull, &defaultVal, &pk); err != nil {
			return fmt.Errorf("scan sqlite table_info %s: %w", tableName, err)
		}
		if name == columnName {
			return rows.Err()
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate sqlite table_info %s: %w", tableName, err)
	}

	stmt := fmt.Sprintf(`ALTER TABLE %s ADD COLUMN %s %s;`, tableName, columnName, columnDef)
	if _, err := db.Exec(stmt); err != nil {
		return fmt.Errorf("migrate sqlite table %s add column %s: %w", tableName, columnName, err)
	}
	return nil
}

// GetSession returns the persisted mapping for conversationID or ErrNotFound.
func (s *Store) GetSession(ctx context.Context, conversationID string) (*SessionRecord, error) {
	var rec SessionRecord
	err := s.db.QueryRowContext(
		ctx,
		`SELECT conversation_id, agent_name, session_id, model_name, last_assistant_message_id, created_at, updated_at
		 FROM sessions WHERE conversation_id = ?`,
		conversationID,
	).Scan(
		&rec.ConversationID,
		&rec.AgentName,
		&rec.SessionID,
		&rec.ModelName,
		&rec.LastAssistantMessageID,
		&rec.CreatedAt,
		&rec.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("query session %q: %w", conversationID, err)
	}
	return &rec, nil
}

// UpsertSession inserts or updates a conversation-to-session mapping while preserving last_assistant_message_id on updates.
func (s *Store) UpsertSession(ctx context.Context, rec SessionRecord) error {
	_, err := s.db.ExecContext(
		ctx,
		`INSERT INTO sessions (conversation_id, agent_name, session_id, model_name, last_assistant_message_id, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
		 ON CONFLICT(conversation_id) DO UPDATE SET
		   agent_name = excluded.agent_name,
		   session_id = excluded.session_id,
		   model_name = excluded.model_name,
		   updated_at = CURRENT_TIMESTAMP`,
		rec.ConversationID, rec.AgentName, rec.SessionID, rec.ModelName, rec.LastAssistantMessageID,
	)
	if err != nil {
		return fmt.Errorf("upsert session %q: %w", rec.ConversationID, err)
	}
	return nil
}

// UpdateLastAssistantMessageID records the most recently returned assistant message ID for conversationID.
func (s *Store) UpdateLastAssistantMessageID(ctx context.Context, conversationID, messageID string) error {
	res, err := s.db.ExecContext(
		ctx,
		`UPDATE sessions SET last_assistant_message_id = ?, updated_at = CURRENT_TIMESTAMP WHERE conversation_id = ?`,
		messageID, conversationID,
	)
	if err != nil {
		return fmt.Errorf("update last assistant message id %q: %w", conversationID, err)
	}
	rowsAffected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("check updated rows for %q: %w", conversationID, err)
	}
	if rowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

// Close closes the underlying SQLite connection.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}
