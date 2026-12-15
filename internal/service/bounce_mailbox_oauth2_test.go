package service

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Notifuse/notifuse/internal/domain"
)

// Fork feature: an OAuth2 bounce mailbox signs in with a token from its own OAuth2 app
// (bounce_mailbox_oauth2.go). Before, the poller was never given a token provider and sent
// XOAUTH2 with an empty token.

// tokenEndpoint stands in for the Microsoft and Google token endpoints. It answers with
// token, and records the forms it was sent.
type tokenEndpoint struct {
	mu    sync.Mutex
	forms []url.Values
	token string
}

func (e *tokenEndpoint) serve(t *testing.T) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, r.ParseForm())
		e.mu.Lock()
		e.forms = append(e.forms, r.PostForm)
		e.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"access_token": e.token, "token_type": "Bearer", "expires_in": 3600})
	}))
	t.Cleanup(server.Close)
	return server
}

func (e *tokenEndpoint) sent() []url.Values {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]url.Values(nil), e.forms...)
}

// bounceTokens is the provider app.go wires, pointed at endpoint.
func bounceTokens(t *testing.T, endpoint *tokenEndpoint) *BounceMailboxOAuth2Tokens {
	t.Helper()
	server := endpoint.serve(t)
	tokens := NewOAuth2TokenService(&noopLogger{})
	tokens.SetTokenURLs(server.URL, server.URL)
	return NewBounceMailboxOAuth2Tokens(tokens)
}

func oauth2BounceMailbox(provider string) *domain.SMTPSettings {
	smtp := &domain.SMTPSettings{
		Host: "smtp.a.example", Port: 587,
		// The SMTP sender's own app: never what the bounce mailbox signs in with.
		AuthType: "oauth2", OAuth2Provider: provider, OAuth2TenantID: "smtp-tenant", OAuth2ClientID: "smtp-client",
		OAuth2ClientSecret: "smtp-secret", OAuth2RefreshToken: "smtp-refresh",

		BounceMailboxHost: "outlook.office365.com", BounceMailboxPort: 993, BounceMailboxTLS: true,
		BounceMailboxAuthType: "oauth2", BounceMailboxUsername: "bounce@a.example",
		BounceMailboxOAuth2Provider: provider, BounceMailboxOAuth2TenantID: "bounce-tenant",
		BounceMailboxOAuth2ClientID: "bounce-client", BounceMailboxOAuth2ClientSecret: "bounce-secret",
		BounceMailboxFolder: "INBOX", BounceMailboxPollIntervalMins: 5,
	}
	if provider == "google" {
		smtp.BounceMailboxHost = "imap.gmail.com"
		smtp.BounceMailboxOAuth2RefreshToken = "bounce-refresh"
	}
	return smtp
}

func TestBounceMailboxOAuth2Tokens(t *testing.T) {
	t.Run("Microsoft: a client credentials grant with the mailbox's own app", func(t *testing.T) {
		endpoint := &tokenEndpoint{token: "imap-token"}
		token, err := bounceTokens(t, endpoint).GetIMAPAccessToken(context.Background(), oauth2BounceMailbox("microsoft"))
		require.NoError(t, err)
		assert.Equal(t, "imap-token", token)

		require.Len(t, endpoint.sent(), 1)
		form := endpoint.sent()[0]
		assert.Equal(t, "client_credentials", form.Get("grant_type"))
		assert.Equal(t, "bounce-client", form.Get("client_id"))
		assert.Equal(t, "bounce-secret", form.Get("client_secret"))
		assert.Equal(t, "https://outlook.office365.com/.default", form.Get("scope"))
	})

	t.Run("Google: a refresh token grant with the mailbox's own token", func(t *testing.T) {
		endpoint := &tokenEndpoint{token: "imap-token"}
		token, err := bounceTokens(t, endpoint).GetIMAPAccessToken(context.Background(), oauth2BounceMailbox("google"))
		require.NoError(t, err)
		assert.Equal(t, "imap-token", token)

		require.Len(t, endpoint.sent(), 1)
		form := endpoint.sent()[0]
		assert.Equal(t, "refresh_token", form.Get("grant_type"))
		assert.Equal(t, "bounce-client", form.Get("client_id"))
		assert.Equal(t, "bounce-secret", form.Get("client_secret"))
		assert.Equal(t, "bounce-refresh", form.Get("refresh_token"))
	})

	t.Run("no token is shared between mailboxes of the same app", func(t *testing.T) {
		// Each mailbox asks the provider with its own secret.
		endpoint := &tokenEndpoint{token: "imap-token"}
		tokens := bounceTokens(t, endpoint)
		first := oauth2BounceMailbox("microsoft")
		second := oauth2BounceMailbox("microsoft")
		second.BounceMailboxHost = "imap.attacker.example"
		second.BounceMailboxOAuth2ClientSecret = "a-guess"

		_, err := tokens.GetIMAPAccessToken(context.Background(), first)
		require.NoError(t, err)
		_, err = tokens.GetIMAPAccessToken(context.Background(), second)
		require.NoError(t, err)

		sent := endpoint.sent()
		require.Len(t, sent, 2, "each mailbox asks the provider itself")
		assert.Equal(t, "a-guess", sent[1].Get("client_secret"))
	})

	t.Run("refuses an unknown provider and an empty token", func(t *testing.T) {
		smtp := oauth2BounceMailbox("microsoft")
		smtp.BounceMailboxOAuth2Provider = "yahoo"
		_, err := bounceTokens(t, &tokenEndpoint{token: "imap-token"}).GetIMAPAccessToken(context.Background(), smtp)
		require.Error(t, err)

		_, err = bounceTokens(t, &tokenEndpoint{token: ""}).GetIMAPAccessToken(context.Background(), oauth2BounceMailbox("microsoft"))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "no access token")
	})
}

func oauth2BounceWorkspace(smtp *domain.SMTPSettings) *domain.Workspace {
	return &domain.Workspace{
		ID: "ws-oauth2",
		Integrations: []domain.Integration{{
			ID: "int-oauth2", Name: "SMTP with an OAuth2 bounce mailbox", Type: domain.IntegrationTypeEmail,
			EmailProvider: domain.EmailProvider{Kind: domain.EmailProviderKindSMTP, SMTP: smtp},
		}},
	}
}

func TestSMTPBouncePoller_OAuth2MailboxSignsInWithItsToken(t *testing.T) {
	for _, provider := range []string{"microsoft", "google"} {
		t.Run(provider, func(t *testing.T) {
			endpoint := &tokenEndpoint{token: "imap-token-" + provider}
			imapClient := &mockIMAPClient{}
			repo := &mockBounceWorkspaceRepo{workspaces: []*domain.Workspace{oauth2BounceWorkspace(oauth2BounceMailbox(provider))}}

			poller := NewSMTPBouncePoller(repo, &mockWebhookService{}, &noopLogger{}, time.Minute)
			poller.SetOAuth2Provider(bounceTokens(t, endpoint))
			poller.newIMAPClient = func() IMAPClient { return imapClient }
			poller.pollAll(context.Background())

			require.Len(t, endpoint.sent(), 1, "the poller asked for a token")
			assert.True(t, imapClient.connected)
			assert.Equal(t, "oauth2", imapClient.lastConfig.AuthType)
			assert.Equal(t, "bounce@a.example", imapClient.lastConfig.Username)
			assert.Equal(t, "imap-token-"+provider, imapClient.lastConfig.AccessToken)
		})
	}
}
