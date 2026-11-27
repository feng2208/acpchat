package store

import (
	"context"
	"errors"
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
	if got.AgentName != "opencode" || got.SessionID != "sess-abc" || got.ModelName != "deepseek-4.1-flash" {
		t.Fatalf("unexpected record: %+v", got)
	}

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
	if got2.SessionID != "sess-xyz" || got2.ModelName != "other-model" {
		t.Fatalf("unexpected updated record: %+v", got2)
	}
}
