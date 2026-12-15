package domain_test

import (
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
