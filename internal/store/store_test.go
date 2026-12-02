package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
)

func TestStoreCRUD(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer st.Close()

	ctx := context.Background()
	if _, err := st.GetSession(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}

	err = st.UpsertSession(ctx, SessionRecord{
		ConversationID: "conv-1",
		AgentName:      "opencode",
		SessionID:      "sess-abc",
		ModelName:      "deepseek-4.1-flash",
	})
	if err != nil {
		t.Fatalf("UpsertSession failed: %v", err)
	}

	got, err := st.GetSession(ctx, "conv-1")
	if err != nil {
		t.Fatalf("GetSession failed: %v", err)
	}
	if got.AgentName != "opencode" || got.SessionID != "sess-abc" || got.ModelName != "deepseek-4.1-flash" || got.LastAssistantMessageID != "" {
		t.Fatalf("unexpected record: %+v", got)
	}

	if err := st.UpdateLastAssistantMessageID(ctx, "conv-1", "msg-1"); err != nil {
		t.Fatalf("UpdateLastAssistantMessageID failed: %v", err)
	}
	if err := st.UpdateLastAssistantMessageID(ctx, "missing", "msg-x"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing conversation, got %v", err)
	}

	// UpsertSession on model/session update must preserve last_assistant_message_id.
	err = st.UpsertSession(ctx, SessionRecord{
		ConversationID: "conv-1",
		AgentName:      "opencode",
		SessionID:      "sess-xyz",
		ModelName:      "other-model",
	})
	if err != nil {
		t.Fatalf("UpsertSession update failed: %v", err)
	}
	got2, err := st.GetSession(ctx, "conv-1")
	if err != nil {
		t.Fatalf("GetSession after update failed: %v", err)
	}
	if got2.SessionID != "sess-xyz" || got2.ModelName != "other-model" || got2.LastAssistantMessageID != "msg-1" {
		t.Fatalf("unexpected updated record: %+v", got2)
	}
}

func TestStoreLegacySchemaMigration(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "acpchat.db")

	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open legacy sqlite: %v", err)
	}
	_, err = rawDB.Exec(`CREATE TABLE sessions (
		conversation_id TEXT PRIMARY KEY,
		agent_name TEXT NOT NULL,
		session_id TEXT NOT NULL,
		model_name TEXT NOT NULL DEFAULT '',
		created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
		updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	);
	INSERT INTO sessions (conversation_id, agent_name, session_id, model_name)
	VALUES ('legacy-conv', 'opencode', 'sess-legacy', 'm1');`)
	if err != nil {
		_ = rawDB.Close()
		t.Fatalf("seed legacy db: %v", err)
	}
	_ = rawDB.Close()

	st, err := Open(dir)
	if err != nil {
		t.Fatalf("Open migrated db failed: %v", err)
	}
	defer st.Close()

	ctx := context.Background()
	rec, err := st.GetSession(ctx, "legacy-conv")
	if err != nil {
		t.Fatalf("GetSession legacy-conv failed: %v", err)
	}
	if rec.SessionID != "sess-legacy" || rec.LastAssistantMessageID != "" {
		t.Fatalf("unexpected migrated record: %+v", rec)
	}

	if err := st.UpdateLastAssistantMessageID(ctx, "legacy-conv", "msg-migrated"); err != nil {
		t.Fatalf("UpdateLastAssistantMessageID on migrated db failed: %v", err)
	}
	rec2, err := st.GetSession(ctx, "legacy-conv")
	if err != nil {
		t.Fatalf("GetSession after update failed: %v", err)
	}
	if rec2.LastAssistantMessageID != "msg-migrated" {
		t.Fatalf("expected msg-migrated, got %q", rec2.LastAssistantMessageID)
	}
}
