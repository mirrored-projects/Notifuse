package domain_test

import (
	"encoding/json"
	"testing"

	"github.com/Notifuse/notifuse/internal/domain"
	"github.com/Notifuse/notifuse/pkg/crypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Fork feature: request validation never keeps a bounce mailbox ciphertext a client sent
// (email_provider_bounce_secrets.go). Another workspace's ciphertext, served by
// workspaces.get, decrypts under the same instance passphrase.
func TestEmailProvider_RequestValidationDropsClientBounceCiphertexts(t *testing.T) {
	const passphrase = "test-passphrase"
	foreign, err := crypto.EncryptString("b-password", passphrase)
	require.NoError(t, err)

	basic := func(password, ciphertext string) domain.EmailProvider {
		return domain.EmailProvider{
			Kind: domain.EmailProviderKindSMTP, RateLimitPerMinute: 25,
			Senders: []domain.EmailSender{domain.NewEmailSender("news@a.example", "A")},
			SMTP: &domain.SMTPSettings{
				Host: "smtp.a.example", Port: 587,
				BounceMailboxHost: "imap.attacker.example", BounceMailboxUsername: "bounce@a.example",
				BounceMailboxPassword: password, EncryptedBounceMailboxPassword: ciphertext,
			},
		}
	}
	googleOAuth2 := func() domain.EmailProvider {
		p := basic("", "")
		p.SMTP.BounceMailboxAuthType = "oauth2"
		p.SMTP.BounceMailboxOAuth2Provider = "google"
		p.SMTP.BounceMailboxOAuth2ClientID = "client"
		p.SMTP.EncryptedBounceMailboxOAuth2ClientSecret = foreign
		p.SMTP.EncryptedBounceMailboxOAuth2RefreshToken = foreign
		return p
	}

	t.Run("create: a ciphertext does not stand in for the password", func(t *testing.T) {
		p := basic("", foreign)
		err := p.ValidateForCreate(passphrase)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "bounce mailbox password is required")
	})

	t.Run("create: the typed password is what gets encrypted", func(t *testing.T) {
		p := basic("own-password", foreign)
		require.NoError(t, p.ValidateForCreate(passphrase))
		got, err := crypto.DecryptFromHexString(p.SMTP.EncryptedBounceMailboxPassword, passphrase)
		require.NoError(t, err)
		assert.Equal(t, "own-password", got)
	})

	t.Run("update: a blank password is left to the service, the ciphertext dropped", func(t *testing.T) {
		p := basic("", foreign)
		require.NoError(t, p.ValidateForUpdate(passphrase))
		assert.Empty(t, p.SMTP.EncryptedBounceMailboxPassword)

		// The allowance ends with the call: the strict validation the service runs after
		// filling the stored ciphertext still wants a password.
		err := p.Validate(passphrase)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "bounce mailbox password is required")
	})

	t.Run("update: OAuth2 ciphertexts are dropped as well", func(t *testing.T) {
		p := googleOAuth2()
		require.NoError(t, p.ValidateForUpdate(passphrase))
		assert.Empty(t, p.SMTP.EncryptedBounceMailboxOAuth2ClientSecret)
		assert.Empty(t, p.SMTP.EncryptedBounceMailboxOAuth2RefreshToken)

		p = googleOAuth2()
		err := p.ValidateForCreate(passphrase)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "oauth2_client_secret is required")
	})

	t.Run("update: everything but the secrets is still validated", func(t *testing.T) {
		p := basic("", "")
		p.SMTP.BounceMailboxUsername = ""
		err := p.ValidateForUpdate(passphrase)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "bounce mailbox username is required")
	})

	t.Run("the requests use them", func(t *testing.T) {
		create := domain.CreateIntegrationRequest{WorkspaceID: "ws", Name: "Relay", Type: domain.IntegrationTypeEmail, Provider: basic("", foreign)}
		require.Error(t, create.Validate(passphrase))

		update := domain.UpdateIntegrationRequest{WorkspaceID: "ws", IntegrationID: "int", Name: "Relay", Provider: basic("", foreign)}
		require.NoError(t, update.Validate(passphrase))
		assert.Empty(t, update.Provider.SMTP.EncryptedBounceMailboxPassword)
	})
}

// Fork feature: the username slot. AfterLoad decrypts encrypted_bounce_mailbox_username into
// bounce_mailbox_username, which workspaces.get serves in clear to every member, so a client's
// ciphertext kept there would come back as its plaintext: workspace B's bounce password, say,
// copied out of B's workspaces.get. With the mailbox switched off, ValidateBounceMailbox never
// ran to make that ciphertext again from the plaintext username.
func TestEmailProvider_RequestValidationDropsClientBounceUsernameCiphertext(t *testing.T) {
	const passphrase = "test-passphrase"
	foreign, err := crypto.EncryptString("b-password", passphrase)
	require.NoError(t, err)

	provider := func(bounceHost, username string) domain.EmailProvider {
		return domain.EmailProvider{
			Kind: domain.EmailProviderKindSMTP, RateLimitPerMinute: 25,
			Senders: []domain.EmailSender{domain.NewEmailSender("news@a.example", "A")},
			SMTP: &domain.SMTPSettings{
				Host: "smtp.a.example", Port: 587,
				BounceMailboxHost: bounceHost, BounceMailboxUsername: username,
				BounceMailboxPassword:          "a-password",
				EncryptedBounceMailboxUsername: foreign,
			},
		}
	}
	validators := map[string]func(*domain.EmailProvider) error{
		"create": func(p *domain.EmailProvider) error { return p.ValidateForCreate(passphrase) },
		"update": func(p *domain.EmailProvider) error { return p.ValidateForUpdate(passphrase) },
	}

	for name, validate := range validators {
		t.Run(name+": mailbox switched off, the ciphertext is dropped", func(t *testing.T) {
			p := provider("", "")
			require.NoError(t, validate(&p))
			assert.Empty(t, p.SMTP.EncryptedBounceMailboxUsername)
		})

		t.Run(name+": mailbox on, a ciphertext does not stand in for the username", func(t *testing.T) {
			p := provider("imap.a.example", "")
			err := validate(&p)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "bounce mailbox username is required")
		})

		t.Run(name+": mailbox on, the typed username is what gets encrypted", func(t *testing.T) {
			p := provider("imap.a.example", "bounce@a.example")
			require.NoError(t, validate(&p))
			got, err := crypto.DecryptFromHexString(p.SMTP.EncryptedBounceMailboxUsername, passphrase)
			require.NoError(t, err)
			assert.Equal(t, "bounce@a.example", got)
		})
	}

	t.Run("the requests use them", func(t *testing.T) {
		create := domain.CreateIntegrationRequest{WorkspaceID: "ws", Name: "Relay", Type: domain.IntegrationTypeEmail, Provider: provider("", "")}
		require.NoError(t, create.Validate(passphrase))
		assert.Empty(t, create.Provider.SMTP.EncryptedBounceMailboxUsername)

		update := domain.UpdateIntegrationRequest{WorkspaceID: "ws", IntegrationID: "int", Name: "Relay", Provider: provider("", "")}
		require.NoError(t, update.Validate(passphrase))
		assert.Empty(t, update.Provider.SMTP.EncryptedBounceMailboxUsername)
	})
}

// Fork feature: a bounce mailbox switched off (no host) keeps no credentials. Nothing signs
// in with them, and any kept would be decrypted and served on the next load.
func TestSMTPSettings_SwitchedOffBounceMailboxKeepsNoCredentials(t *testing.T) {
	const passphrase = "test-passphrase"
	encrypt := func(plaintext string) string {
		ciphertext, err := crypto.EncryptString(plaintext, passphrase)
		require.NoError(t, err)
		return ciphertext
	}
	switchedOff := func() *domain.SMTPSettings {
		return &domain.SMTPSettings{
			Host: "smtp.a.example", Port: 587,
			BounceMailboxUsername: "bounce@a.example", BounceMailboxPassword: "a-password",
			BounceMailboxOAuth2ClientSecret: "a-client-secret", BounceMailboxOAuth2RefreshToken: "a-refresh-token",
			EncryptedBounceMailboxUsername:           encrypt("b-password"),
			EncryptedBounceMailboxPassword:           encrypt("b-password"),
			EncryptedBounceMailboxOAuth2ClientSecret: encrypt("b-client-secret"),
			EncryptedBounceMailboxOAuth2RefreshToken: encrypt("b-refresh-token"),
		}
	}
	requireNone := func(t *testing.T, s *domain.SMTPSettings) {
		t.Helper()
		assert.Empty(t, s.BounceMailboxUsername)
		assert.Empty(t, s.BounceMailboxPassword)
		assert.Empty(t, s.BounceMailboxOAuth2ClientSecret)
		assert.Empty(t, s.BounceMailboxOAuth2RefreshToken)
		assert.Empty(t, s.EncryptedBounceMailboxUsername)
		assert.Empty(t, s.EncryptedBounceMailboxPassword)
		assert.Empty(t, s.EncryptedBounceMailboxOAuth2ClientSecret)
		assert.Empty(t, s.EncryptedBounceMailboxOAuth2RefreshToken)
	}
	provider := func(smtp *domain.SMTPSettings) domain.EmailProvider {
		return domain.EmailProvider{
			Kind: domain.EmailProviderKindSMTP, RateLimitPerMinute: 25,
			Senders: []domain.EmailSender{domain.NewEmailSender("news@a.example", "A")},
			SMTP:    smtp,
		}
	}

	t.Run("dropped by the request validators", func(t *testing.T) {
		p := provider(switchedOff())
		require.NoError(t, p.ValidateForCreate(passphrase))
		requireNone(t, p.SMTP)

		p = provider(switchedOff())
		require.NoError(t, p.ValidateForUpdate(passphrase))
		requireNone(t, p.SMTP)
	})

	t.Run("dropped before a save", func(t *testing.T) {
		integration := domain.Integration{ID: "int", Name: "Relay", Type: domain.IntegrationTypeEmail, EmailProvider: provider(switchedOff())}
		require.NoError(t, integration.BeforeSave(passphrase))
		requireNone(t, integration.EmailProvider.SMTP)
	})

	t.Run("dropped unopened on a load, whatever an earlier version stored", func(t *testing.T) {
		stored := []byte(`{"id":"int","name":"Relay","type":"email","email_provider":{"kind":"smtp",` +
			`"rate_limit_per_minute":25,"smtp":{"host":"smtp.a.example","port":587,` +
			`"encrypted_bounce_mailbox_username":"` + encrypt("b-password") + `",` +
			`"encrypted_bounce_mailbox_password":"` + encrypt("b-password") + `"}}}`)
		var loaded domain.Integration
		require.NoError(t, json.Unmarshal(stored, &loaded))
		require.NoError(t, loaded.AfterLoad(passphrase))
		requireNone(t, loaded.EmailProvider.SMTP)

		loaded.Redact()
		served, err := json.Marshal(loaded)
		require.NoError(t, err)
		assert.NotContains(t, string(served), "b-password")
	})

	t.Run("a mailbox switched on keeps and opens its own", func(t *testing.T) {
		on := switchedOff()
		on.BounceMailboxHost = "imap.a.example"
		on.ClearBounceMailboxCiphertexts()
		integration := domain.Integration{ID: "int", Name: "Relay", Type: domain.IntegrationTypeEmail, EmailProvider: provider(on)}
		require.NoError(t, integration.BeforeSave(passphrase))
		require.NoError(t, integration.AfterLoad(passphrase))
		assert.Equal(t, "bounce@a.example", integration.EmailProvider.SMTP.BounceMailboxUsername)
		assert.Equal(t, "a-password", integration.EmailProvider.SMTP.BounceMailboxPassword)
	})
}
