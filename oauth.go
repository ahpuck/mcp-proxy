package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/client/transport"
)

// FileTokenStore implements transport.TokenStore by persisting tokens as JSON files.
type FileTokenStore struct {
	path string
	mu   sync.RWMutex
}

// NewFileTokenStore creates a FileTokenStore that reads/writes tokens to the given path.
func NewFileTokenStore(path string) *FileTokenStore {
	return &FileTokenStore{path: path}
}

// GetToken reads the token from disk. Returns transport.ErrNoToken if the file does not exist.
func (s *FileTokenStore) GetToken(ctx context.Context) (*transport.Token, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	data, err := os.ReadFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, transport.ErrNoToken
		}
		return nil, fmt.Errorf("reading token file: %w", err)
	}

	var token transport.Token
	if err := json.Unmarshal(data, &token); err != nil {
		return nil, fmt.Errorf("parsing token file: %w", err)
	}
	return &token, nil
}

// SaveToken writes the token to disk atomically (write temp + rename) with 0600 permissions.
func (s *FileTokenStore) SaveToken(ctx context.Context, token *transport.Token) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("creating token directory: %w", err)
	}

	data, err := json.MarshalIndent(token, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling token: %w", err)
	}

	tmpPath := s.path + ".tmp"
	if err := os.WriteFile(tmpPath, data, 0600); err != nil {
		return fmt.Errorf("writing temp token file: %w", err)
	}

	if err := os.Rename(tmpPath, s.path); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("renaming token file: %w", err)
	}

	return nil
}

// clientRegistration holds a dynamically-registered client_id and optional secret,
// persisted so that refresh tokens remain valid across proxy restarts.
type clientRegistration struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret,omitempty"`
}

// clientRegistrationPath returns the path for persisting a dynamic client registration
// alongside the token file (e.g., /path/to/datadog.json → /path/to/datadog.client.json).
func clientRegistrationPath(tokenFile string) string {
	ext := filepath.Ext(tokenFile)
	return tokenFile[:len(tokenFile)-len(ext)] + ".client" + ext
}

// loadClientRegistration reads a previously saved dynamic client registration.
func loadClientRegistration(tokenFile string) *clientRegistration {
	path := clientRegistrationPath(tokenFile)
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var reg clientRegistration
	if err := json.Unmarshal(data, &reg); err != nil {
		return nil
	}
	if reg.ClientID == "" {
		return nil
	}
	return &reg
}

// saveClientRegistration persists a dynamic client registration to disk.
func saveClientRegistration(tokenFile, clientID, clientSecret string) {
	path := clientRegistrationPath(tokenFile)
	dir := filepath.Dir(path)
	_ = os.MkdirAll(dir, 0700)
	reg := clientRegistration{ClientID: clientID, ClientSecret: clientSecret}
	data, err := json.MarshalIndent(reg, "", "  ")
	if err != nil {
		log.Printf("Failed to marshal client registration: %v", err)
		return
	}
	tmpPath := path + ".tmp"
	if err := os.WriteFile(tmpPath, data, 0600); err != nil {
		log.Printf("Failed to write client registration: %v", err)
		return
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		log.Printf("Failed to rename client registration file: %v", err)
	}
}

// handleOAuthFlow runs a browser-based OAuth authorization flow.
// It extracts the OAuthHandler from the error, starts a local callback server,
// opens the browser for authorization, waits for the callback, and exchanges the code.
func handleOAuthFlow(oauthErr error, callbackPort int) error {
	handler := client.GetOAuthHandler(oauthErr)
	if handler == nil {
		return fmt.Errorf("no OAuth handler available in error")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	// Try dynamic client registration if no client ID is configured
	if handler.GetClientID() == "" {
		if regErr := handler.RegisterClient(ctx, "mcp-proxy"); regErr != nil {
			log.Printf("OAuth dynamic client registration failed: %v", regErr)
		}
	}
	if handler.GetClientID() == "" {
		return fmt.Errorf("no OAuth client ID available (set clientId in config or ensure server supports dynamic registration)")
	}

	// Generate PKCE parameters
	codeVerifier, err := client.GenerateCodeVerifier()
	if err != nil {
		return fmt.Errorf("generating code verifier: %w", err)
	}
	codeChallenge := client.GenerateCodeChallenge(codeVerifier)
	state, err := client.GenerateState()
	if err != nil {
		return fmt.Errorf("generating state: %w", err)
	}
	handler.SetExpectedState(state)

	// Get authorization URL
	authURL, err := handler.GetAuthorizationURL(ctx, state, codeChallenge)
	if err != nil {
		return fmt.Errorf("getting authorization URL: %w", err)
	}

	// Channel to receive the authorization code from the callback
	type callbackResult struct {
		code  string
		state string
		err   error
	}
	resultCh := make(chan callbackResult, 1)

	// Start local callback server
	var callbackOnce sync.Once
	mux := http.NewServeMux()
	mux.HandleFunc("/oauth/callback", func(w http.ResponseWriter, r *http.Request) {
		callbackOnce.Do(func() {
			code := r.URL.Query().Get("code")
			cbState := r.URL.Query().Get("state")
			errParam := r.URL.Query().Get("error")

			if errParam != "" {
				errDesc := r.URL.Query().Get("error_description")
				w.WriteHeader(http.StatusBadRequest)
				fmt.Fprintf(w, "Authorization failed: %s - %s", errParam, errDesc)
				resultCh <- callbackResult{err: fmt.Errorf("OAuth error: %s - %s", errParam, errDesc)}
				return
			}

			if code == "" {
				w.WriteHeader(http.StatusBadRequest)
				fmt.Fprint(w, "Missing authorization code")
				resultCh <- callbackResult{err: fmt.Errorf("missing authorization code in callback")}
				return
			}

			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "<html><body><h1>Authorization successful!</h1><p>You can close this tab.</p></body></html>")
			resultCh <- callbackResult{code: code, state: cbState}
		})
	})

	listener, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", callbackPort))
	if err != nil {
		return fmt.Errorf("starting callback server on port %d: %w", callbackPort, err)
	}

	srv := &http.Server{Handler: mux}
	go func() {
		if sErr := srv.Serve(listener); sErr != nil && !errors.Is(sErr, http.ErrServerClosed) {
			log.Printf("OAuth callback server error: %v", sErr)
		}
	}()
	defer func() {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutdownCancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	// Open browser
	log.Printf("Opening browser for OAuth authorization: %s", authURL)
	openBrowser(authURL)

	// Wait for callback or timeout
	select {
	case result := <-resultCh:
		if result.err != nil {
			return result.err
		}
		// Exchange authorization code for token
		if err := handler.ProcessAuthorizationResponse(ctx, result.code, result.state, codeVerifier); err != nil {
			return fmt.Errorf("exchanging authorization code: %w", err)
		}
		log.Printf("OAuth authorization completed successfully")
		return nil
	case <-ctx.Done():
		return fmt.Errorf("OAuth flow timed out waiting for callback")
	}
}

// openBrowser opens the given URL in the default browser.
func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "linux":
		cmd = exec.Command("xdg-open", url)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	default:
		log.Printf("Please open the following URL in your browser: %s", url)
		return
	}
	if err := cmd.Start(); err != nil {
		log.Printf("Failed to open browser, please open manually: %s", url)
	}
}
