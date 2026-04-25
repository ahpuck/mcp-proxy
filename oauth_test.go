package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/client/transport"
)

func TestFileTokenStore_SaveAndGet(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "token.json")
	store := NewFileTokenStore(path)

	ctx := context.Background()
	token := &transport.Token{
		AccessToken:  "access-123",
		TokenType:    "Bearer",
		RefreshToken: "refresh-456",
		ExpiresIn:    3600,
		Scope:        "read write",
		ExpiresAt:    time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
	}

	// Save
	if err := store.SaveToken(ctx, token); err != nil {
		t.Fatalf("SaveToken failed: %v", err)
	}

	// Verify file permissions
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat failed: %v", err)
	}
	perm := info.Mode().Perm()
	if perm != 0600 {
		t.Errorf("expected file permissions 0600, got %04o", perm)
	}

	// Get
	got, err := store.GetToken(ctx)
	if err != nil {
		t.Fatalf("GetToken failed: %v", err)
	}

	if got.AccessToken != token.AccessToken {
		t.Errorf("AccessToken: got %q, want %q", got.AccessToken, token.AccessToken)
	}
	if got.TokenType != token.TokenType {
		t.Errorf("TokenType: got %q, want %q", got.TokenType, token.TokenType)
	}
	if got.RefreshToken != token.RefreshToken {
		t.Errorf("RefreshToken: got %q, want %q", got.RefreshToken, token.RefreshToken)
	}
	if got.ExpiresIn != token.ExpiresIn {
		t.Errorf("ExpiresIn: got %d, want %d", got.ExpiresIn, token.ExpiresIn)
	}
	if got.Scope != token.Scope {
		t.Errorf("Scope: got %q, want %q", got.Scope, token.Scope)
	}
}

func TestFileTokenStore_GetToken_NoFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nonexistent.json")
	store := NewFileTokenStore(path)

	ctx := context.Background()
	_, err := store.GetToken(ctx)
	if err == nil {
		t.Fatal("expected error for missing file, got nil")
	}
	if !errors.Is(err, transport.ErrNoToken) {
		t.Errorf("expected error to wrap transport.ErrNoToken, got: %v", err)
	}
}

func TestFileTokenStore_AtomicWrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "token.json")
	store := NewFileTokenStore(path)

	ctx := context.Background()

	// Write initial token
	token1 := &transport.Token{
		AccessToken: "first-token",
		TokenType:   "Bearer",
	}
	if err := store.SaveToken(ctx, token1); err != nil {
		t.Fatalf("SaveToken (first) failed: %v", err)
	}

	// Overwrite with second token
	token2 := &transport.Token{
		AccessToken: "second-token",
		TokenType:   "Bearer",
	}
	if err := store.SaveToken(ctx, token2); err != nil {
		t.Fatalf("SaveToken (second) failed: %v", err)
	}

	// Verify the overwrite succeeded
	got, err := store.GetToken(ctx)
	if err != nil {
		t.Fatalf("GetToken failed: %v", err)
	}
	if got.AccessToken != "second-token" {
		t.Errorf("AccessToken: got %q, want %q", got.AccessToken, "second-token")
	}

	// Verify no temp files are left behind
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir failed: %v", err)
	}
	for _, entry := range entries {
		if filepath.Ext(entry.Name()) == ".tmp" {
			t.Errorf("temp file left behind: %s", entry.Name())
		}
	}
}

func TestFileTokenStore_ContextCancelled(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "token.json")
	store := NewFileTokenStore(path)

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancel immediately

	token := &transport.Token{
		AccessToken: "should-not-save",
		TokenType:   "Bearer",
	}

	// SaveToken should return context error
	err := store.SaveToken(ctx, token)
	if err == nil {
		t.Fatal("expected error from cancelled context, got nil")
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("expected context.Canceled, got: %v", err)
	}

	// GetToken should return context error
	_, err = store.GetToken(ctx)
	if err == nil {
		t.Fatal("expected error from cancelled context, got nil")
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("expected context.Canceled, got: %v", err)
	}
}

func TestFileTokenStore_CreatesParentDirs(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "deep", "token.json")
	store := NewFileTokenStore(path)

	ctx := context.Background()
	token := &transport.Token{
		AccessToken: "nested-token",
		TokenType:   "Bearer",
	}

	if err := store.SaveToken(ctx, token); err != nil {
		t.Fatalf("SaveToken with nested dirs failed: %v", err)
	}

	got, err := store.GetToken(ctx)
	if err != nil {
		t.Fatalf("GetToken after nested save failed: %v", err)
	}
	if got.AccessToken != "nested-token" {
		t.Errorf("AccessToken: got %q, want %q", got.AccessToken, "nested-token")
	}
}
