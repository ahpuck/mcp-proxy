package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/client/transport"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

type Client struct {
	mu                sync.RWMutex
	name              string
	needPing          bool
	needManualStart   bool
	client            *client.Client
	options           *OptionsV2
	oauthCallbackPort int
	oauthConfig       *OAuthClientConfig
	clientConfig      *MCPClientConfigV2
}

func (c *Client) getClient() *client.Client {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.client
}

func (c *Client) setClient(cl *client.Client) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.client = cl
}

// buildOAuthConfig constructs a transport.OAuthConfig from the proxy's OAuthClientConfig.
// If no clientId is configured, it loads a previously saved dynamic registration.
func buildOAuthConfig(oc *OAuthClientConfig) client.OAuthConfig {
	redirectURI := oc.RedirectURI
	if redirectURI == "" && oc.CallbackPort > 0 {
		redirectURI = fmt.Sprintf("http://127.0.0.1:%d/oauth/callback", oc.CallbackPort)
	}
	tokenFile := oc.TokenFile
	if tokenFile == "" {
		tokenFile = ".mcp-proxy-token.json"
	}
	clientID := oc.ClientID
	clientSecret := oc.ClientSecret
	if clientID == "" {
		if reg := loadClientRegistration(tokenFile); reg != nil {
			clientID = reg.ClientID
			if clientSecret == "" {
				clientSecret = reg.ClientSecret
			}
			log.Printf("Loaded saved client registration: %s", clientID)
		}
	}
	return client.OAuthConfig{
		ClientID:              clientID,
		ClientSecret:          clientSecret,
		RedirectURI:           redirectURI,
		Scopes:                oc.Scopes,
		PKCEEnabled:           oc.PKCEEnabled,
		TokenStore:            NewFileTokenStore(tokenFile),
		AuthServerMetadataURL: oc.AuthServerMetadataURL,
	}
}

// createTransportClient builds a new mcp-go client from the stored config.
// Used both on initial construction and during reconnection.
func createTransportClient(name string, conf *MCPClientConfigV2) (*client.Client, error) {
	clientInfo, pErr := parseMCPClientConfigV2(conf)
	if pErr != nil {
		return nil, pErr
	}
	switch v := clientInfo.(type) {
	case *StdioMCPClientConfig:
		envs := make([]string, 0, len(v.Env))
		for kk, vv := range v.Env {
			envs = append(envs, fmt.Sprintf("%s=%s", kk, vv))
		}
		return client.NewStdioMCPClient(v.Command, envs, v.Args...)
	case *SSEMCPClientConfig:
		var options []transport.ClientOption
		if len(v.Headers) > 0 {
			options = append(options, client.WithHeaders(v.Headers))
		}
		if v.OAuth != nil {
			oc := buildOAuthConfig(v.OAuth)
			return client.NewOAuthSSEClient(v.URL, oc, options...)
		}
		return client.NewSSEMCPClient(v.URL, options...)
	case *StreamableMCPClientConfig:
		var options []transport.StreamableHTTPCOption
		if len(v.Headers) > 0 {
			options = append(options, transport.WithHTTPHeaders(v.Headers))
		}
		if v.Timeout > 0 {
			options = append(options, transport.WithHTTPTimeout(v.Timeout))
		}
		if v.OAuth != nil {
			oc := buildOAuthConfig(v.OAuth)
			return client.NewOAuthStreamableHttpClient(v.URL, oc, options...)
		}
		return client.NewStreamableHttpClient(v.URL, options...)
	}
	return nil, errors.New("invalid client type")
}

func newMCPClient(name string, conf *MCPClientConfigV2) (*Client, error) {
	mcpClient, err := createTransportClient(name, conf)
	if err != nil {
		return nil, err
	}
	clientInfo, _ := parseMCPClientConfigV2(conf)
	_, isStdio := clientInfo.(*StdioMCPClientConfig)

	var callbackPort int
	var oauthConf *OAuthClientConfig
	if conf.OAuth != nil {
		callbackPort = conf.OAuth.CallbackPort
		oauthConf = conf.OAuth
	}

	return &Client{
		name:              name,
		needPing:          !isStdio,
		needManualStart:   !isStdio,
		client:            mcpClient,
		options:           conf.Options,
		oauthCallbackPort: callbackPort,
		oauthConfig:       oauthConf,
		clientConfig:      conf,
	}, nil
}

func (c *Client) addToMCPServer(ctx context.Context, clientInfo mcp.Implementation, mcpServer *server.MCPServer) error {
	if c.needManualStart {
		err := c.client.Start(ctx)
		if err != nil {
			if c.oauthCallbackPort > 0 && client.IsOAuthAuthorizationRequiredError(err) {
				log.Printf("<%s> OAuth authorization required during Start, initiating browser flow", c.name)
				if flowErr := handleOAuthFlow(err, c.oauthCallbackPort); flowErr != nil {
					return fmt.Errorf("OAuth flow failed: %w", flowErr)
				}
				c.persistClientRegistration()
				// Retry Start after successful OAuth flow
				if err = c.client.Start(ctx); err != nil {
					return fmt.Errorf("Start failed after OAuth flow: %w", err)
				}
			} else {
				return err
			}
		}
	}
	initRequest := mcp.InitializeRequest{}
	initRequest.Params.ProtocolVersion = mcp.LATEST_PROTOCOL_VERSION
	initRequest.Params.ClientInfo = clientInfo
	initRequest.Params.Capabilities = mcp.ClientCapabilities{
		Experimental: make(map[string]any),
		Roots:        nil,
		Sampling:     nil,
	}
	_, err := c.client.Initialize(ctx, initRequest)
	if err != nil {
		if c.oauthCallbackPort > 0 && client.IsOAuthAuthorizationRequiredError(err) {
			log.Printf("<%s> OAuth authorization required during Initialize, initiating browser flow", c.name)
			if flowErr := handleOAuthFlow(err, c.oauthCallbackPort); flowErr != nil {
				return fmt.Errorf("OAuth flow failed: %w", flowErr)
			}
			c.persistClientRegistration()
			// Retry Initialize after successful OAuth flow
			_, err = c.client.Initialize(ctx, initRequest)
			if err != nil {
				return fmt.Errorf("Initialize failed after OAuth flow: %w", err)
			}
		} else {
			return err
		}
	}
	log.Printf("<%s> Successfully initialized MCP client", c.name)

	err = c.addToolsToServer(ctx, clientInfo, mcpServer)
	if err != nil {
		return err
	}
	_ = c.addPromptsToServer(ctx, mcpServer)
	_ = c.addResourcesToServer(ctx, mcpServer)
	_ = c.addResourceTemplatesToServer(ctx, mcpServer)

	if c.needPing {
		go c.startPingTask(ctx, clientInfo)
	}
	if c.oauthConfig != nil {
		go c.startTokenRefreshTask(ctx)
	}
	return nil
}

// reconnect tears down the upstream client and builds a fresh one.
// Returns the new client (already Started + Initialized) or an error.
func (c *Client) reconnect(ctx context.Context, clientInfo mcp.Implementation) error {
	log.Printf("<%s> Reconnecting to upstream server", c.name)

	oldClient := c.getClient()
	if oldClient != nil {
		_ = oldClient.Close()
	}

	newClient, err := createTransportClient(c.name, c.clientConfig)
	if err != nil {
		log.Printf("<%s> Reconnect: failed to create transport client: %v", c.name, err)
		return err
	}

	if c.needManualStart {
		if err = newClient.Start(ctx); err != nil {
			if c.oauthCallbackPort > 0 && client.IsOAuthAuthorizationRequiredError(err) {
				log.Printf("<%s> Reconnect: OAuth authorization required, initiating browser flow", c.name)
				if flowErr := handleOAuthFlow(err, c.oauthCallbackPort); flowErr != nil {
					return fmt.Errorf("reconnect OAuth flow failed: %w", flowErr)
				}
				c.persistClientRegistration()
				if err = newClient.Start(ctx); err != nil {
					return fmt.Errorf("reconnect Start failed after OAuth: %w", err)
				}
			} else {
				return fmt.Errorf("reconnect Start failed: %w", err)
			}
		}
	}

	initRequest := mcp.InitializeRequest{}
	initRequest.Params.ProtocolVersion = mcp.LATEST_PROTOCOL_VERSION
	initRequest.Params.ClientInfo = clientInfo
	initRequest.Params.Capabilities = mcp.ClientCapabilities{
		Experimental: make(map[string]any),
	}
	if _, err = newClient.Initialize(ctx, initRequest); err != nil {
		if c.oauthCallbackPort > 0 && client.IsOAuthAuthorizationRequiredError(err) {
			log.Printf("<%s> Reconnect: OAuth authorization required during Initialize", c.name)
			if flowErr := handleOAuthFlow(err, c.oauthCallbackPort); flowErr != nil {
				return fmt.Errorf("reconnect OAuth flow failed: %w", flowErr)
			}
			c.persistClientRegistration()
			if _, err = newClient.Initialize(ctx, initRequest); err != nil {
				return fmt.Errorf("reconnect Initialize failed after OAuth: %w", err)
			}
		} else {
			return fmt.Errorf("reconnect Initialize failed: %w", err)
		}
	}

	c.setClient(newClient)
	log.Printf("<%s> Reconnected successfully", c.name)
	return nil
}

func (c *Client) startPingTask(ctx context.Context, clientInfo mcp.Implementation) {
	interval := 30 * time.Second
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	failCount := 0
	for {
		select {
		case <-ctx.Done():
			log.Printf("<%s> Context done, stopping ping", c.name)
			return
		case <-ticker.C:
			if err := c.getClient().Ping(ctx); err != nil {
				if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
					return
				}
				failCount++
				log.Printf("<%s> MCP Ping failed: %v (count=%d)", c.name, err, failCount)
			} else if failCount > 0 {
				log.Printf("<%s> MCP Ping recovered after %d failures, reconnecting upstream", c.name, failCount)
				failCount = 0
				if err := c.reconnect(ctx, clientInfo); err != nil {
					log.Printf("<%s> Reconnect failed: %v", c.name, err)
				}
			}
		}
	}
}

// persistClientRegistration saves the dynamically-registered client_id from the
// OAuthHandler so it survives proxy restarts and refresh tokens remain valid.
func (c *Client) persistClientRegistration() {
	if c.oauthConfig == nil {
		return
	}
	// Don't overwrite a statically-configured client ID
	if c.oauthConfig.ClientID != "" {
		return
	}
	handler := c.getOAuthHandler()
	if handler == nil {
		return
	}
	clientID := handler.GetClientID()
	if clientID == "" {
		return
	}
	tokenFile := c.oauthConfig.TokenFile
	if tokenFile == "" {
		tokenFile = ".mcp-proxy-token.json"
	}
	saveClientRegistration(tokenFile, clientID, handler.GetClientSecret())
	log.Printf("<%s> Saved client registration: %s", c.name, clientID)
}

// getOAuthHandler extracts the OAuthHandler from the underlying transport.
func (c *Client) getOAuthHandler() *transport.OAuthHandler {
	trans := c.getClient().GetTransport()
	if sh, ok := trans.(*transport.StreamableHTTP); ok {
		return sh.GetOAuthHandler()
	}
	if se, ok := trans.(*transport.SSE); ok {
		return se.GetOAuthHandler()
	}
	return nil
}

// startTokenRefreshTask proactively refreshes the OAuth token before it expires,
// so long-running batch operations never hit an expired access token.
func (c *Client) startTokenRefreshTask(ctx context.Context) {
	if c.oauthConfig == nil {
		return
	}
	tokenStore := NewFileTokenStore(c.oauthConfig.TokenFile)
	if c.oauthConfig.TokenFile == "" {
		tokenStore = NewFileTokenStore(".mcp-proxy-token.json")
	}

	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			token, err := tokenStore.GetToken(ctx)
			if err != nil {
				continue
			}
			if token.ExpiresAt.IsZero() {
				continue
			}
			remaining := time.Until(token.ExpiresAt)
			if remaining > 5*time.Minute {
				continue
			}
			if token.RefreshToken == "" {
				log.Printf("<%s> Token expires in %s but no refresh token available", c.name, remaining.Round(time.Second))
				continue
			}

			handler := c.getOAuthHandler()
			if handler == nil {
				continue
			}

			log.Printf("<%s> Token expires in %s, proactively refreshing", c.name, remaining.Round(time.Second))
			_, refreshErr := handler.RefreshToken(ctx, token.RefreshToken)
			if refreshErr != nil {
				log.Printf("<%s> Proactive token refresh failed: %v", c.name, refreshErr)
				// If refresh fails and we have a callback port, trigger browser flow
				if c.oauthCallbackPort > 0 {
					log.Printf("<%s> Attempting browser-based reauthorization", c.name)
					oauthErr := &transport.OAuthAuthorizationRequiredError{Handler: handler}
					if flowErr := handleOAuthFlow(oauthErr, c.oauthCallbackPort); flowErr != nil {
						log.Printf("<%s> Browser reauthorization failed: %v", c.name, flowErr)
					} else {
						c.persistClientRegistration()
						log.Printf("<%s> Browser reauthorization succeeded", c.name)
					}
				}
			} else {
				log.Printf("<%s> Proactive token refresh succeeded", c.name)
			}
		}
	}
}

// isTransportError returns true for errors indicating a broken connection
// (as opposed to a valid error response from the upstream server).
func isTransportError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "transport error") ||
		strings.Contains(msg, "no route to host") ||
		strings.Contains(msg, "no such host") ||
		strings.Contains(msg, "connection refused") ||
		strings.Contains(msg, "connection reset") ||
		strings.Contains(msg, "broken pipe") ||
		strings.Contains(msg, "EOF")
}

// callToolWithRetry wraps CallTool with reauthorization and transport-error
// reconnection. On transport errors it rebuilds the upstream client and retries once.
func (c *Client) callToolWithRetry(ctx context.Context, clientInfo mcp.Implementation) server.ToolHandlerFunc {
	return func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		result, err := c.getClient().CallTool(ctx, request)
		if err == nil {
			return result, nil
		}

		if client.IsOAuthAuthorizationRequiredError(err) && c.oauthCallbackPort > 0 {
			log.Printf("<%s> Tool call failed with OAuth authorization required, initiating browser flow", c.name)
			if flowErr := handleOAuthFlow(err, c.oauthCallbackPort); flowErr != nil {
				log.Printf("<%s> Runtime reauthorization failed: %v", c.name, flowErr)
				return nil, fmt.Errorf("OAuth reauthorization failed: %w", flowErr)
			}
			c.persistClientRegistration()
			log.Printf("<%s> Runtime reauthorization succeeded, retrying tool call", c.name)
			return c.getClient().CallTool(ctx, request)
		}

		if isTransportError(err) {
			log.Printf("<%s> Tool call failed with transport error: %v, attempting reconnect", c.name, err)
			if reconnErr := c.reconnect(ctx, clientInfo); reconnErr != nil {
				log.Printf("<%s> Reconnect during tool call failed: %v", c.name, reconnErr)
				return nil, fmt.Errorf("transport error (reconnect failed): %w", err)
			}
			return c.getClient().CallTool(ctx, request)
		}

		return nil, err
	}
}

func (c *Client) addToolsToServer(ctx context.Context, clientInfo mcp.Implementation, mcpServer *server.MCPServer) error {
	toolsRequest := mcp.ListToolsRequest{}
	filterFunc := func(toolName string) bool {
		return true
	}

	if c.options != nil && c.options.ToolFilter != nil && len(c.options.ToolFilter.List) > 0 {
		filterSet := make(map[string]struct{})
		mode := ToolFilterMode(strings.ToLower(string(c.options.ToolFilter.Mode)))
		for _, toolName := range c.options.ToolFilter.List {
			filterSet[toolName] = struct{}{}
		}
		switch mode {
		case ToolFilterModeAllow:
			filterFunc = func(toolName string) bool {
				_, inList := filterSet[toolName]
				if !inList {
					log.Printf("<%s> Ignoring tool %s as it is not in allow list", c.name, toolName)
				}
				return inList
			}
		case ToolFilterModeBlock:
			filterFunc = func(toolName string) bool {
				_, inList := filterSet[toolName]
				if inList {
					log.Printf("<%s> Ignoring tool %s as it is in block list", c.name, toolName)
				}
				return !inList
			}
		default:
			log.Printf("<%s> Unknown tool filter mode: %s, skipping tool filter", c.name, mode)
		}
	}

	handler := c.callToolWithRetry(ctx, clientInfo)

	for {
		tools, err := c.getClient().ListTools(ctx, toolsRequest)
		if err != nil {
			return err
		}
		if tools == nil {
			return fmt.Errorf("<%s> ListTools returned nil response without error", c.name)
		}
		if len(tools.Tools) == 0 {
			break
		}
		log.Printf("<%s> Successfully listed %d tools", c.name, len(tools.Tools))
		for _, tool := range tools.Tools {
			if filterFunc(tool.Name) {
				log.Printf("<%s> Adding tool %s", c.name, tool.Name)
				mcpServer.AddTool(tool, handler)
			}
		}
		if tools.NextCursor == "" {
			break
		}
		toolsRequest.Params.Cursor = tools.NextCursor
	}

	return nil
}

func (c *Client) addPromptsToServer(ctx context.Context, mcpServer *server.MCPServer) error {
	promptsRequest := mcp.ListPromptsRequest{}
	for {
		prompts, err := c.getClient().ListPrompts(ctx, promptsRequest)
		if err != nil {
			return err
		}
		if prompts == nil {
			return fmt.Errorf("<%s> ListPrompts returned nil response without error", c.name)
		}
		if len(prompts.Prompts) == 0 {
			break
		}
		log.Printf("<%s> Successfully listed %d prompts", c.name, len(prompts.Prompts))
		for _, prompt := range prompts.Prompts {
			log.Printf("<%s> Adding prompt %s", c.name, prompt.Name)
			mcpServer.AddPrompt(prompt, func(ctx context.Context, request mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
				return c.getClient().GetPrompt(ctx, request)
			})
		}
		if prompts.NextCursor == "" {
			break
		}
		promptsRequest.Params.Cursor = prompts.NextCursor
	}
	return nil
}

func (c *Client) addResourcesToServer(ctx context.Context, mcpServer *server.MCPServer) error {
	resourcesRequest := mcp.ListResourcesRequest{}
	for {
		resources, err := c.getClient().ListResources(ctx, resourcesRequest)
		if err != nil {
			return err
		}
		if resources == nil {
			return fmt.Errorf("<%s> ListResources returned nil response without error", c.name)
		}
		if len(resources.Resources) == 0 {
			break
		}
		log.Printf("<%s> Successfully listed %d resources", c.name, len(resources.Resources))
		for _, resource := range resources.Resources {
			log.Printf("<%s> Adding resource %s", c.name, resource.Name)
			mcpServer.AddResource(resource, func(ctx context.Context, request mcp.ReadResourceRequest) ([]mcp.ResourceContents, error) {
				readResource, e := c.getClient().ReadResource(ctx, request)
				if e != nil {
					return nil, e
				}
				return readResource.Contents, nil
			})
		}
		if resources.NextCursor == "" {
			break
		}
		resourcesRequest.Params.Cursor = resources.NextCursor

	}
	return nil
}

func (c *Client) addResourceTemplatesToServer(ctx context.Context, mcpServer *server.MCPServer) error {
	resourceTemplatesRequest := mcp.ListResourceTemplatesRequest{}
	for {
		resourceTemplates, err := c.getClient().ListResourceTemplates(ctx, resourceTemplatesRequest)
		if err != nil {
			return err
		}
		if resourceTemplates == nil || len(resourceTemplates.ResourceTemplates) == 0 {
			break
		}
		log.Printf("<%s> Successfully listed %d resource templates", c.name, len(resourceTemplates.ResourceTemplates))
		for _, resourceTemplate := range resourceTemplates.ResourceTemplates {
			log.Printf("<%s> Adding resource template %s", c.name, resourceTemplate.Name)
			mcpServer.AddResourceTemplate(resourceTemplate, func(ctx context.Context, request mcp.ReadResourceRequest) ([]mcp.ResourceContents, error) {
				readResource, e := c.getClient().ReadResource(ctx, request)
				if e != nil {
					return nil, e
				}
				return readResource.Contents, nil
			})
		}
		if resourceTemplates.NextCursor == "" {
			break
		}
		resourceTemplatesRequest.Params.Cursor = resourceTemplates.NextCursor
	}
	return nil
}

func (c *Client) Close() error {
	cl := c.getClient()
	if cl != nil {
		return cl.Close()
	}
	return nil
}

type Server struct {
	tokens    []string
	mcpServer *server.MCPServer
	handler   http.Handler
}

func newMCPServer(name string, serverConfig *MCPProxyConfigV2, clientConfig *MCPClientConfigV2) (*Server, error) {
	serverOpts := []server.ServerOption{
		server.WithResourceCapabilities(true, true),
		server.WithRecovery(),
	}

	if clientConfig.Options.LogEnabled.OrElse(false) {
		serverOpts = append(serverOpts, server.WithLogging())
	}
	mcpServer := server.NewMCPServer(
		name,
		serverConfig.Version,
		serverOpts...,
	)

	var handler http.Handler

	switch serverConfig.Type {
	case MCPServerTypeSSE:
		handler = server.NewSSEServer(
			mcpServer,
			server.WithStaticBasePath(name),
			server.WithBaseURL(serverConfig.BaseURL),
		)
	case MCPServerTypeStreamable:
		handler = server.NewStreamableHTTPServer(
			mcpServer,
			server.WithStateLess(true),
		)
	default:
		return nil, fmt.Errorf("unknown server type: %s", serverConfig.Type)
	}
	srv := &Server{
		mcpServer: mcpServer,
		handler:   handler,
	}

	if clientConfig.Options != nil && len(clientConfig.Options.AuthTokens) > 0 {
		srv.tokens = clientConfig.Options.AuthTokens
	}

	return srv, nil
}
