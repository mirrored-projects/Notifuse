package service

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/Notifuse/notifuse/config"
	"github.com/Notifuse/notifuse/internal/domain"
	"github.com/Notifuse/notifuse/internal/domain/mocks"
	"github.com/Notifuse/notifuse/pkg/crypto"
	pkgmocks "github.com/Notifuse/notifuse/pkg/mocks"
	"github.com/golang/mock/gomock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Fork feature: the bounce mailbox secrets never come from a client's ciphertext
// (bounce_mailbox_secrets.go). Workspaces serve those ciphertexts to every member, and one
// passphrase encrypts every workspace's secrets, so a ciphertext copied out of workspace B
// and saved into workspace A would make A's bounce poller sign in with B's password, at a
// host A chose. The same must not happen to A's own stored secret when the host changes.

const bounceTestKey = "secret_key" // the passphrase the services below are built with

func bounceEncrypt(t *testing.T, plaintext string) string {
	t.Helper()
	ciphertext, err := crypto.EncryptString(plaintext, bounceTestKey)
	require.NoError(t, err)
	return ciphertext
}

func bounceDecrypt(t *testing.T, ciphertext string) string {
	t.Helper()
	plaintext, err := crypto.DecryptFromHexString(ciphertext, bounceTestKey)
	require.NoError(t, err)
	return plaintext
}

var bounceSenders = []domain.EmailSender{domain.NewEmailSender("news@a.example", "A")}

// storedBasicMailbox is workspace A's SMTP integration as the repository loads it: decrypted,
// with its ciphertexts.
func storedBasicMailbox(t *testing.T) domain.EmailProvider {
	return domain.EmailProvider{
		Kind: domain.EmailProviderKindSMTP, RateLimitPerMinute: 25, Senders: bounceSenders,
		SMTP: &domain.SMTPSettings{
			Host: "smtp.a.example", Port: 587,
			BounceMailboxHost: "imap.a.example", BounceMailboxPort: 993, BounceMailboxTLS: true,
			BounceMailboxAuthType: "basic", BounceMailboxUsername: "bounce@a.example",
			BounceMailboxPassword:          "a-password",
			EncryptedBounceMailboxPassword: bounceEncrypt(t, "a-password"),
		},
	}
}

func storedOAuth2Mailbox(t *testing.T, provider string) domain.EmailProvider {
	smtp := &domain.SMTPSettings{
		Host: "smtp.a.example", Port: 587,
		BounceMailboxHost: "outlook.office365.com", BounceMailboxPort: 993, BounceMailboxTLS: true,
		BounceMailboxAuthType: "oauth2", BounceMailboxUsername: "bounce@a.example",
		BounceMailboxOAuth2Provider: provider, BounceMailboxOAuth2ClientID: "client-a",
		BounceMailboxOAuth2ClientSecret:          "a-client-secret",
		EncryptedBounceMailboxOAuth2ClientSecret: bounceEncrypt(t, "a-client-secret"),
	}
	if provider == "microsoft" {
		smtp.BounceMailboxOAuth2TenantID = "tenant-a"
	} else {
		smtp.BounceMailboxHost = "imap.gmail.com"
		smtp.BounceMailboxOAuth2RefreshToken = "a-refresh-token"
		smtp.EncryptedBounceMailboxOAuth2RefreshToken = bounceEncrypt(t, "a-refresh-token")
	}
	return domain.EmailProvider{Kind: domain.EmailProviderKindSMTP, RateLimitPerMinute: 25, Senders: bounceSenders, SMTP: smtp}
}

// editOf is what a client sends to edit a stored mailbox: everything but the secrets.
func editOf(stored domain.EmailProvider) domain.EmailProvider {
	smtp := *stored.SMTP
	smtp.BounceMailboxPassword, smtp.EncryptedBounceMailboxPassword = "", ""
	smtp.BounceMailboxOAuth2ClientSecret, smtp.EncryptedBounceMailboxOAuth2ClientSecret = "", ""
	smtp.BounceMailboxOAuth2RefreshToken, smtp.EncryptedBounceMailboxOAuth2RefreshToken = "", ""
	smtp.EncryptedBounceMailboxUsername = ""
	stored.SMTP = &smtp
	return stored
}

func TestResolveBounceMailboxSecrets(t *testing.T) {
	foreign := bounceEncrypt(t, "b-password") // workspace B's, as workspaces.get served it

	resolve := func(t *testing.T, stored, incoming domain.EmailProvider) (*domain.SMTPSettings, error) {
		t.Helper()
		updated := &domain.Integration{Type: domain.IntegrationTypeEmail, EmailProvider: incoming}
		existing := &domain.Integration{Type: domain.IntegrationTypeEmail, EmailProvider: stored}
		err := resolveBounceMailboxSecrets(updated, existing)
		return updated.EmailProvider.SMTP, err
	}
	requireReentry := func(t *testing.T, err error, secret string) {
		t.Helper()
		require.Error(t, err)
		var validation domain.ValidationError
		require.True(t, errors.As(err, &validation), "a 400 the console can show, not a 500")
		assert.Equal(t, "enter the bounce mailbox "+secret+" again: the mailbox host, port, TLS or account changed", validation.Message)
	}

	t.Run("a foreign ciphertext is replaced by the stored one", func(t *testing.T) {
		stored := storedBasicMailbox(t)
		in := editOf(stored)
		in.SMTP.EncryptedBounceMailboxPassword = foreign
		got, err := resolve(t, stored, in)
		require.NoError(t, err)
		assert.Equal(t, stored.SMTP.EncryptedBounceMailboxPassword, got.EncryptedBounceMailboxPassword)
		assert.Equal(t, "a-password", bounceDecrypt(t, got.EncryptedBounceMailboxPassword))
	})

	t.Run("an unchanged mailbox with a blank password keeps the stored one", func(t *testing.T) {
		stored := storedBasicMailbox(t)
		in := editOf(stored)
		in.SMTP.BounceMailboxFolder = "Bounces" // an edit of something else
		got, err := resolve(t, stored, in)
		require.NoError(t, err)
		assert.Equal(t, stored.SMTP.EncryptedBounceMailboxPassword, got.EncryptedBounceMailboxPassword)
	})

	t.Run("a new password wins over any ciphertext", func(t *testing.T) {
		stored := storedBasicMailbox(t)
		in := editOf(stored)
		in.SMTP.BounceMailboxPassword = "rotated"
		in.SMTP.EncryptedBounceMailboxPassword = foreign
		got, err := resolve(t, stored, in)
		require.NoError(t, err)
		assert.Empty(t, got.EncryptedBounceMailboxPassword, "cleared, so validation encrypts the new one")
		assert.Equal(t, "rotated", got.BounceMailboxPassword)
	})

	t.Run("a host change without a new password is refused", func(t *testing.T) {
		stored := storedBasicMailbox(t)
		in := editOf(stored)
		in.SMTP.BounceMailboxHost = "imap.attacker.example"
		_, err := resolve(t, stored, in)
		requireReentry(t, err, "password")

		// Echoing the stored ciphertext back does not help either.
		in.SMTP.EncryptedBounceMailboxPassword = stored.SMTP.EncryptedBounceMailboxPassword
		_, err = resolve(t, stored, in)
		requireReentry(t, err, "password")
	})

	t.Run("a port or TLS change without a new password is refused", func(t *testing.T) {
		changes := map[string]func(*domain.SMTPSettings){
			"port":              func(s *domain.SMTPSettings) { s.BounceMailboxPort = 995 },
			"TLS off":           func(s *domain.SMTPSettings) { s.BounceMailboxTLS = false },
			"TLS off, port 143": func(s *domain.SMTPSettings) { s.BounceMailboxTLS, s.BounceMailboxPort = false, 143 },
		}
		for name, change := range changes {
			t.Run(name, func(t *testing.T) {
				stored := storedBasicMailbox(t)
				in := editOf(stored)
				change(in.SMTP)
				_, err := resolve(t, stored, in)
				requireReentry(t, err, "password")
			})
		}
	})

	t.Run("TLS switched back on without a new password is refused", func(t *testing.T) {
		stored := storedBasicMailbox(t)
		stored.SMTP.BounceMailboxTLS, stored.SMTP.BounceMailboxPort = false, 143
		in := editOf(stored)
		in.SMTP.BounceMailboxTLS, in.SMTP.BounceMailboxPort = true, 993
		_, err := resolve(t, stored, in)
		requireReentry(t, err, "password")
	})

	t.Run("a port or TLS change with a new password is accepted", func(t *testing.T) {
		stored := storedBasicMailbox(t)
		in := editOf(stored)
		in.SMTP.BounceMailboxTLS, in.SMTP.BounceMailboxPort = false, 143
		in.SMTP.BounceMailboxPassword = "typed-again"
		got, err := resolve(t, stored, in)
		require.NoError(t, err)
		assert.Empty(t, got.EncryptedBounceMailboxPassword, "cleared, so validation encrypts the typed one")
	})

	t.Run("an account change without a new password is refused", func(t *testing.T) {
		stored := storedBasicMailbox(t)
		in := editOf(stored)
		in.SMTP.BounceMailboxUsername = "other@a.example"
		_, err := resolve(t, stored, in)
		requireReentry(t, err, "password")
	})

	t.Run("a host change with a new password is accepted", func(t *testing.T) {
		stored := storedBasicMailbox(t)
		in := editOf(stored)
		in.SMTP.BounceMailboxHost = "imap2.a.example"
		in.SMTP.BounceMailboxPassword = "new-password"
		got, err := resolve(t, stored, in)
		require.NoError(t, err)
		assert.Empty(t, got.EncryptedBounceMailboxPassword)
	})

	t.Run("OAuth2 Microsoft: unchanged keeps the client secret, a foreign one is replaced", func(t *testing.T) {
		stored := storedOAuth2Mailbox(t, "microsoft")
		in := editOf(stored)
		in.SMTP.EncryptedBounceMailboxOAuth2ClientSecret = bounceEncrypt(t, "b-client-secret")
		got, err := resolve(t, stored, in)
		require.NoError(t, err)
		assert.Equal(t, "a-client-secret", bounceDecrypt(t, got.EncryptedBounceMailboxOAuth2ClientSecret))
	})

	t.Run("OAuth2 Microsoft: a changed target without a new client secret is refused", func(t *testing.T) {
		changes := map[string]func(*domain.SMTPSettings){
			"host":      func(s *domain.SMTPSettings) { s.BounceMailboxHost = "imap.attacker.example" },
			"port":      func(s *domain.SMTPSettings) { s.BounceMailboxPort = 143 },
			"TLS off":   func(s *domain.SMTPSettings) { s.BounceMailboxTLS = false },
			"username":  func(s *domain.SMTPSettings) { s.BounceMailboxUsername = "other@a.example" },
			"provider":  func(s *domain.SMTPSettings) { s.BounceMailboxOAuth2Provider = "google" },
			"tenant":    func(s *domain.SMTPSettings) { s.BounceMailboxOAuth2TenantID = "tenant-b" },
			"client id": func(s *domain.SMTPSettings) { s.BounceMailboxOAuth2ClientID = "client-b" },
		}
		for name, change := range changes {
			t.Run(name, func(t *testing.T) {
				stored := storedOAuth2Mailbox(t, "microsoft")
				in := editOf(stored)
				change(in.SMTP)
				_, err := resolve(t, stored, in)
				requireReentry(t, err, "OAuth2 client secret")
			})
		}
	})

	t.Run("OAuth2 Google: a changed client without a new refresh token is refused", func(t *testing.T) {
		stored := storedOAuth2Mailbox(t, "google")
		in := editOf(stored)
		in.SMTP.BounceMailboxOAuth2ClientID = "client-b"
		in.SMTP.BounceMailboxOAuth2ClientSecret = "b-client-secret" // typed in, the token is not
		_, err := resolve(t, stored, in)
		requireReentry(t, err, "OAuth2 refresh token")
	})

	t.Run("OAuth2 Google: unchanged keeps both secrets", func(t *testing.T) {
		stored := storedOAuth2Mailbox(t, "google")
		got, err := resolve(t, stored, editOf(stored))
		require.NoError(t, err)
		assert.Equal(t, "a-client-secret", bounceDecrypt(t, got.EncryptedBounceMailboxOAuth2ClientSecret))
		assert.Equal(t, "a-refresh-token", bounceDecrypt(t, got.EncryptedBounceMailboxOAuth2RefreshToken))
	})

	t.Run("no stored SMTP block: a client ciphertext does not stand in for the password", func(t *testing.T) {
		stored := domain.EmailProvider{Kind: domain.EmailProviderKindSES, SES: &domain.AmazonSESSettings{Region: "eu-west-1"}}
		in := editOf(storedBasicMailbox(t))
		in.SMTP.EncryptedBounceMailboxPassword = foreign
		_, err := resolve(t, stored, in)
		var validation domain.ValidationError
		require.True(t, errors.As(err, &validation), "got %v", err)
		assert.Equal(t, "bounce mailbox password is required", validation.Message)

		in.SMTP.BounceMailboxPassword = "typed"
		got, err := resolve(t, stored, in)
		require.NoError(t, err)
		assert.Empty(t, got.EncryptedBounceMailboxPassword, "cleared, so validation encrypts the typed one")
	})

	t.Run("a mailbox switched off drops its secrets", func(t *testing.T) {
		stored := storedBasicMailbox(t)
		in := editOf(stored)
		in.SMTP.BounceMailboxHost = ""
		in.SMTP.EncryptedBounceMailboxPassword = stored.SMTP.EncryptedBounceMailboxPassword
		got, err := resolve(t, stored, in)
		require.NoError(t, err)
		assert.Empty(t, got.EncryptedBounceMailboxPassword)
	})

	t.Run("a secret the mailbox does not sign in with is dropped", func(t *testing.T) {
		// Switched from a password to OAuth2: the password must not linger, or switching back
		// after a host change would bring it to the new host.
		stored := storedBasicMailbox(t)
		in := editOf(stored)
		in.SMTP.BounceMailboxAuthType = "oauth2"
		in.SMTP.BounceMailboxOAuth2Provider = "microsoft"
		in.SMTP.BounceMailboxOAuth2TenantID = "tenant-a"
		in.SMTP.BounceMailboxOAuth2ClientID = "client-a"
		in.SMTP.BounceMailboxOAuth2ClientSecret = "typed"
		in.SMTP.EncryptedBounceMailboxPassword = stored.SMTP.EncryptedBounceMailboxPassword
		got, err := resolve(t, stored, in)
		require.NoError(t, err)
		assert.Empty(t, got.EncryptedBounceMailboxPassword)
	})
}

func newBounceWorkspaceService(ctrl *gomock.Controller) (*WorkspaceService, *mocks.MockWorkspaceRepository, *mocks.MockAuthService) {
	repo := mocks.NewMockWorkspaceRepository(ctrl)
	auth := mocks.NewMockAuthService(ctrl)
	logger := pkgmocks.NewMockLogger(ctrl)
	logger.EXPECT().WithField(gomock.Any(), gomock.Any()).Return(logger).AnyTimes()
	logger.EXPECT().Error(gomock.Any()).AnyTimes()
	logger.EXPECT().Info(gomock.Any()).AnyTimes()
	service := NewWorkspaceService(
		repo,
		mocks.NewMockUserRepository(ctrl),
		mocks.NewMockTaskRepository(ctrl),
		logger,
		mocks.NewMockUserServiceInterface(ctrl),
		auth,
		pkgmocks.NewMockMailer(ctrl),
		&config.Config{RootEmail: "root@example.com"},
		mocks.NewMockContactService(ctrl),
		mocks.NewMockListService(ctrl),
		mocks.NewMockContactListService(ctrl),
		mocks.NewMockTemplateService(ctrl),
		mocks.NewMockWebhookRegistrationService(ctrl),
		bounceTestKey,
		&SupabaseService{},
		&DNSVerificationService{},
		&BlogService{},
		fullyLicensedProvider(ctrl),
		WorkspaceInvitationAuth{},
	)
	return service, repo, auth
}

// reloaded is a saved integration as the bounce poller gets it: encrypted, stored as JSON,
// loaded and decrypted.
func reloaded(t *testing.T, integration *domain.Integration) *domain.Integration {
	t.Helper()
	require.NoError(t, integration.BeforeSave(bounceTestKey))
	stored, err := json.Marshal(integration)
	require.NoError(t, err)
	var loaded domain.Integration
	require.NoError(t, json.Unmarshal(stored, &loaded))
	require.NoError(t, loaded.AfterLoad(bounceTestKey))
	return &loaded
}

const bounceWorkspaceID = "workspace-a"
const bounceIntegrationID = "int_smtp"

// updateFromBody runs an update as the HTTP handler does: decode, request validation, then the
// service. It returns the integration the poller would load afterwards, or the refusal.
func updateFromBody(t *testing.T, stored domain.EmailProvider, provider domain.EmailProvider) (*domain.Integration, error) {
	t.Helper()
	ctrl := gomock.NewController(t)
	service, repo, auth := newBounceWorkspaceService(ctrl)

	body, err := json.Marshal(map[string]interface{}{
		"workspace_id": bounceWorkspaceID, "integration_id": bounceIntegrationID, "name": "Relay", "provider": provider,
	})
	require.NoError(t, err)
	var req domain.UpdateIntegrationRequest
	require.NoError(t, json.Unmarshal(body, &req))
	if err := req.Validate(bounceTestKey); err != nil {
		return nil, err
	}

	ctx := context.Background()
	auth.EXPECT().AuthenticateUserForWorkspace(ctx, bounceWorkspaceID).
		Return(ctx, &domain.User{ID: "owner-a"}, &domain.UserWorkspace{UserID: "owner-a", WorkspaceID: bounceWorkspaceID, Role: "owner"}, nil)
	repo.EXPECT().GetByID(ctx, bounceWorkspaceID).Return(&domain.Workspace{
		ID: bounceWorkspaceID, Name: "A",
		Integrations: domain.Integrations{{ID: bounceIntegrationID, Name: "Relay", Type: domain.IntegrationTypeEmail, EmailProvider: stored}},
	}, nil)
	var saved *domain.Workspace
	repo.EXPECT().Update(ctx, gomock.Any()).DoAndReturn(func(_ context.Context, w *domain.Workspace) error {
		saved = w
		return nil
	}).MaxTimes(1)

	if err := service.UpdateIntegration(ctx, req); err != nil {
		require.Nil(t, saved, "a refused update must not be saved")
		return nil, err
	}
	require.NotNil(t, saved)
	got := saved.GetIntegrationByID(bounceIntegrationID)
	require.NotNil(t, got)
	return reloaded(t, got), nil
}

func TestUpdateIntegration_BounceMailboxSecrets(t *testing.T) {
	t.Run("an edit that leaves the password blank keeps it, with no ciphertext sent back", func(t *testing.T) {
		stored := storedBasicMailbox(t)
		in := editOf(stored)
		in.SMTP.BounceMailboxFolder = "Bounces"
		got, err := updateFromBody(t, stored, in)
		require.NoError(t, err)
		assert.Equal(t, "a-password", got.EmailProvider.SMTP.BounceMailboxPassword)
		assert.Equal(t, "Bounces", got.EmailProvider.SMTP.BounceMailboxFolder)
	})

	t.Run("cross-tenant: another workspace's ciphertext is not what gets saved", func(t *testing.T) {
		stored := storedBasicMailbox(t)
		in := editOf(stored)
		in.SMTP.EncryptedBounceMailboxPassword = bounceEncrypt(t, "b-password")
		got, err := updateFromBody(t, stored, in)
		require.NoError(t, err)
		assert.Equal(t, "a-password", got.EmailProvider.SMTP.BounceMailboxPassword)
	})

	t.Run("cross-tenant: with no stored mailbox, a foreign ciphertext is refused, never saved", func(t *testing.T) {
		stored := storedBasicMailbox(t)
		stored.SMTP.BounceMailboxHost, stored.SMTP.BounceMailboxUsername = "", ""
		stored.SMTP.BounceMailboxPassword, stored.SMTP.EncryptedBounceMailboxPassword = "", ""
		in := editOf(storedBasicMailbox(t))
		in.SMTP.BounceMailboxHost = "imap.attacker.example"
		in.SMTP.EncryptedBounceMailboxPassword = bounceEncrypt(t, "b-password")
		_, err := updateFromBody(t, stored, in)
		var validation domain.ValidationError
		require.True(t, errors.As(err, &validation), "got %v", err)
		assert.Equal(t, "bounce mailbox password is required", validation.Message)
	})

	t.Run("redirect: a new host with the password left blank is refused", func(t *testing.T) {
		stored := storedBasicMailbox(t)
		in := editOf(stored)
		in.SMTP.BounceMailboxHost = "imap.attacker.example"
		_, err := updateFromBody(t, stored, in)
		var validation domain.ValidationError
		require.True(t, errors.As(err, &validation), "got %v", err)
		assert.Contains(t, validation.Message, "enter the bounce mailbox password again")
	})

	t.Run("downgrade: TLS off on port 143 with the password left blank is refused", func(t *testing.T) {
		// Signed in over plain IMAP, the stored password would cross the network in clear.
		stored := storedBasicMailbox(t)
		in := editOf(stored)
		in.SMTP.BounceMailboxTLS, in.SMTP.BounceMailboxPort = false, 143
		_, err := updateFromBody(t, stored, in)
		var validation domain.ValidationError
		require.True(t, errors.As(err, &validation), "got %v", err)
		assert.Contains(t, validation.Message, "enter the bounce mailbox password again")
	})

	t.Run("a port change with the password left blank is refused", func(t *testing.T) {
		stored := storedBasicMailbox(t)
		in := editOf(stored)
		in.SMTP.BounceMailboxPort = 995
		_, err := updateFromBody(t, stored, in)
		var validation domain.ValidationError
		require.True(t, errors.As(err, &validation), "got %v", err)
		assert.Contains(t, validation.Message, "enter the bounce mailbox password again")
	})

	t.Run("a blank port is the stored 993, not a change", func(t *testing.T) {
		stored := storedBasicMailbox(t)
		in := editOf(stored)
		in.SMTP.BounceMailboxPort = 0
		got, err := updateFromBody(t, stored, in)
		require.NoError(t, err)
		assert.Equal(t, "a-password", got.EmailProvider.SMTP.BounceMailboxPassword)
		assert.Equal(t, 993, got.EmailProvider.SMTP.BounceMailboxPort)
	})

	t.Run("a new password replaces the stored one", func(t *testing.T) {
		stored := storedBasicMailbox(t)
		in := editOf(stored)
		in.SMTP.BounceMailboxHost = "imap2.a.example"
		in.SMTP.BounceMailboxPassword = "rotated"
		in.SMTP.EncryptedBounceMailboxPassword = bounceEncrypt(t, "b-password")
		got, err := updateFromBody(t, stored, in)
		require.NoError(t, err)
		assert.Equal(t, "rotated", got.EmailProvider.SMTP.BounceMailboxPassword)
	})

	t.Run("OAuth2: a new client ID with the secret left blank is refused", func(t *testing.T) {
		stored := storedOAuth2Mailbox(t, "microsoft")
		in := editOf(stored)
		in.SMTP.BounceMailboxOAuth2ClientID = "client-b"
		_, err := updateFromBody(t, stored, in)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "enter the bounce mailbox OAuth2 client secret again")
	})
}

func TestCreateIntegration_IgnoresClientBounceCiphertexts(t *testing.T) {
	foreign := func(t *testing.T) domain.EmailProvider {
		in := editOf(storedBasicMailbox(t))
		in.SMTP.BounceMailboxHost = "imap.attacker.example"
		in.SMTP.EncryptedBounceMailboxPassword = bounceEncrypt(t, "b-password")
		return in
	}

	t.Run("the request is refused without the plaintext", func(t *testing.T) {
		req := domain.CreateIntegrationRequest{WorkspaceID: bounceWorkspaceID, Name: "Relay", Type: domain.IntegrationTypeEmail, Provider: foreign(t)}
		err := req.Validate(bounceTestKey)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "bounce mailbox password is required")
	})

	create := func(t *testing.T, provider domain.EmailProvider) (*domain.Integration, error) {
		ctrl := gomock.NewController(t)
		service, repo, auth := newBounceWorkspaceService(ctrl)
		ctx := context.Background()
		auth.EXPECT().AuthenticateUserForWorkspace(ctx, bounceWorkspaceID).
			Return(ctx, &domain.User{ID: "owner-a"}, &domain.UserWorkspace{UserID: "owner-a", WorkspaceID: bounceWorkspaceID, Role: "owner"}, nil)
		repo.EXPECT().GetByID(ctx, bounceWorkspaceID).Return(&domain.Workspace{ID: bounceWorkspaceID, Name: "A"}, nil)
		var saved *domain.Workspace
		repo.EXPECT().Update(ctx, gomock.Any()).DoAndReturn(func(_ context.Context, w *domain.Workspace) error {
			saved = w
			return nil
		}).MaxTimes(1)
		// Straight to the service, as a caller that skips the request validation would.
		id, err := service.CreateIntegration(ctx, domain.CreateIntegrationRequest{
			WorkspaceID: bounceWorkspaceID, Name: "Relay", Type: domain.IntegrationTypeEmail, Provider: provider,
		})
		if err != nil {
			require.Nil(t, saved)
			return nil, err
		}
		got := saved.GetIntegrationByID(id)
		require.NotNil(t, got)
		return reloaded(t, got), nil
	}

	t.Run("the service clears it too, so nothing is saved", func(t *testing.T) {
		_, err := create(t, foreign(t))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "bounce mailbox password is required")
	})

	t.Run("a typed password is what gets saved", func(t *testing.T) {
		in := foreign(t)
		in.SMTP.BounceMailboxPassword = "own-password"
		got, err := create(t, in)
		require.NoError(t, err)
		assert.Equal(t, "own-password", got.EmailProvider.SMTP.BounceMailboxPassword)
	})
}

func TestEmailService_TestEmailProvider_IgnoresClientBounceCiphertexts(t *testing.T) {
	for _, integrationID := range []string{"", bounceIntegrationID} {
		name := "unsaved provider"
		if integrationID != "" {
			name = "saved integration"
		}
		t.Run(name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			auth := mocks.NewMockAuthService(ctrl)
			repo := mocks.NewMockWorkspaceRepository(ctrl)
			smtp := mocks.NewMockEmailProviderService(ctrl)
			service := EmailService{logger: pkgmocks.NewMockLogger(ctrl), authService: auth, secretKey: bounceTestKey, workspaceRepo: repo, smtpService: smtp}

			ctx := context.Background()
			auth.EXPECT().AuthenticateUserForWorkspace(gomock.Any(), bounceWorkspaceID).
				Return(ctx, &domain.User{ID: "owner-a"}, &domain.UserWorkspace{UserID: "owner-a", WorkspaceID: bounceWorkspaceID, Role: "owner"}, nil)
			if integrationID != "" {
				repo.EXPECT().GetByID(gomock.Any(), bounceWorkspaceID).Return(&domain.Workspace{
					ID: bounceWorkspaceID,
					Integrations: domain.Integrations{{
						ID: bounceIntegrationID, Name: "Relay", Type: domain.IntegrationTypeEmail, EmailProvider: storedBasicMailbox(t),
					}},
				}, nil)
			}
			var sent domain.SendEmailProviderRequest
			smtp.EXPECT().SendEmail(gomock.Any(), gomock.Any()).DoAndReturn(func(_ context.Context, r domain.SendEmailProviderRequest) error {
				sent = r
				return nil
			})

			provider := editOf(storedBasicMailbox(t))
			provider.SMTP.BounceMailboxHost = "imap.attacker.example"
			provider.SMTP.EncryptedBounceMailboxUsername = bounceEncrypt(t, "b-password")
			provider.SMTP.EncryptedBounceMailboxPassword = bounceEncrypt(t, "b-password")
			provider.SMTP.EncryptedBounceMailboxOAuth2ClientSecret = bounceEncrypt(t, "b-client-secret")
			provider.SMTP.EncryptedBounceMailboxOAuth2RefreshToken = bounceEncrypt(t, "b-refresh-token")

			require.NoError(t, service.TestEmailProvider(ctx, bounceWorkspaceID, integrationID, provider, "to@a.example"))
			require.NotNil(t, sent.Provider)
			got := sent.Provider.SMTP
			assert.Empty(t, got.EncryptedBounceMailboxUsername)
			assert.Empty(t, got.EncryptedBounceMailboxPassword)
			assert.Empty(t, got.EncryptedBounceMailboxOAuth2ClientSecret)
			assert.Empty(t, got.EncryptedBounceMailboxOAuth2RefreshToken)
			assert.Empty(t, got.BounceMailboxPassword, "nothing decrypts or fills a bounce secret on the test path")
		})
	}
}

// createFromBody runs a create as the HTTP handler does: decode, request validation, then the
// service. It returns the integration as the next load serves it, or the refusal.
func createFromBody(t *testing.T, provider domain.EmailProvider) (*domain.Integration, error) {
	t.Helper()
	ctrl := gomock.NewController(t)
	service, repo, auth := newBounceWorkspaceService(ctrl)

	body, err := json.Marshal(map[string]interface{}{
		"workspace_id": bounceWorkspaceID, "name": "Relay", "type": domain.IntegrationTypeEmail, "provider": provider,
	})
	require.NoError(t, err)
	var req domain.CreateIntegrationRequest
	require.NoError(t, json.Unmarshal(body, &req))
	if err := req.Validate(bounceTestKey); err != nil {
		return nil, err
	}

	ctx := context.Background()
	auth.EXPECT().AuthenticateUserForWorkspace(ctx, bounceWorkspaceID).
		Return(ctx, &domain.User{ID: "owner-a"}, &domain.UserWorkspace{UserID: "owner-a", WorkspaceID: bounceWorkspaceID, Role: "owner"}, nil)
	repo.EXPECT().GetByID(ctx, bounceWorkspaceID).Return(&domain.Workspace{ID: bounceWorkspaceID, Name: "A"}, nil)
	var saved *domain.Workspace
	repo.EXPECT().Update(ctx, gomock.Any()).DoAndReturn(func(_ context.Context, w *domain.Workspace) error {
		saved = w
		return nil
	}).MaxTimes(1)

	id, err := service.CreateIntegration(ctx, req)
	if err != nil {
		require.Nil(t, saved, "a refused create must not be saved")
		return nil, err
	}
	got := saved.GetIntegrationByID(id)
	require.NotNil(t, got)
	return reloaded(t, got), nil
}

// served is the integration as workspaces.get returns it to any member.
func served(t *testing.T, integration *domain.Integration) string {
	t.Helper()
	integration.Redact()
	body, err := json.Marshal(integration)
	require.NoError(t, err)
	return string(body)
}

// The username slot: AfterLoad decrypts encrypted_bounce_mailbox_username into
// bounce_mailbox_username, and workspaces.get serves that in clear. b3602072 kept a client's
// ciphertext there whenever the mailbox had no host, so saving workspace B's bounce password
// ciphertext into workspace A's username slot made workspaces.get return the password.
func TestBounceMailboxUsernameSlot_NeverDecryptsClientCiphertext(t *testing.T) {
	// Workspace B's bounce password, as workspaces.get served it to a member of B.
	foreign := func(t *testing.T) string { return bounceEncrypt(t, "b-password") }

	switchedOff := func(t *testing.T) domain.EmailProvider {
		in := editOf(storedBasicMailbox(t))
		in.SMTP.BounceMailboxHost, in.SMTP.BounceMailboxUsername = "", ""
		in.SMTP.EncryptedBounceMailboxUsername = foreign(t)
		return in
	}
	switchedOn := func(t *testing.T) domain.EmailProvider {
		in := editOf(storedBasicMailbox(t))
		in.SMTP.BounceMailboxPassword = "a-password"
		in.SMTP.EncryptedBounceMailboxUsername = foreign(t)
		return in
	}

	t.Run("create, host blank", func(t *testing.T) {
		got, err := createFromBody(t, switchedOff(t))
		require.NoError(t, err)
		assert.Empty(t, got.EmailProvider.SMTP.BounceMailboxUsername)
		assert.Empty(t, got.EmailProvider.SMTP.EncryptedBounceMailboxUsername)
		assert.NotContains(t, served(t, got), "b-password")
	})

	t.Run("create, host set: the username is the typed one", func(t *testing.T) {
		got, err := createFromBody(t, switchedOn(t))
		require.NoError(t, err)
		assert.Equal(t, "bounce@a.example", got.EmailProvider.SMTP.BounceMailboxUsername)
		assert.NotContains(t, served(t, got), "b-password")
	})

	t.Run("create, host blank, straight to the service", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		service, repo, auth := newBounceWorkspaceService(ctrl)
		ctx := context.Background()
		auth.EXPECT().AuthenticateUserForWorkspace(ctx, bounceWorkspaceID).
			Return(ctx, &domain.User{ID: "owner-a"}, &domain.UserWorkspace{UserID: "owner-a", WorkspaceID: bounceWorkspaceID, Role: "owner"}, nil)
		repo.EXPECT().GetByID(ctx, bounceWorkspaceID).Return(&domain.Workspace{ID: bounceWorkspaceID, Name: "A"}, nil)
		var saved *domain.Workspace
		repo.EXPECT().Update(ctx, gomock.Any()).DoAndReturn(func(_ context.Context, w *domain.Workspace) error {
			saved = w
			return nil
		})
		id, err := service.CreateIntegration(ctx, domain.CreateIntegrationRequest{
			WorkspaceID: bounceWorkspaceID, Name: "Relay", Type: domain.IntegrationTypeEmail, Provider: switchedOff(t),
		})
		require.NoError(t, err)
		got := reloaded(t, saved.GetIntegrationByID(id))
		assert.Empty(t, got.EmailProvider.SMTP.BounceMailboxUsername)
		assert.NotContains(t, served(t, got), "b-password")
	})

	t.Run("update, host blank", func(t *testing.T) {
		got, err := updateFromBody(t, storedBasicMailbox(t), switchedOff(t))
		require.NoError(t, err)
		assert.Empty(t, got.EmailProvider.SMTP.BounceMailboxUsername)
		assert.Empty(t, got.EmailProvider.SMTP.EncryptedBounceMailboxUsername)
		assert.NotContains(t, served(t, got), "b-password")
	})

	t.Run("update, host set: the username is the typed one", func(t *testing.T) {
		got, err := updateFromBody(t, storedBasicMailbox(t), switchedOn(t))
		require.NoError(t, err)
		assert.Equal(t, "bounce@a.example", got.EmailProvider.SMTP.BounceMailboxUsername)
		assert.NotContains(t, served(t, got), "b-password")
	})

	t.Run("update, host blank, straight to the resolver", func(t *testing.T) {
		updated := &domain.Integration{Type: domain.IntegrationTypeEmail, EmailProvider: switchedOff(t)}
		existing := &domain.Integration{Type: domain.IntegrationTypeEmail, EmailProvider: storedBasicMailbox(t)}
		require.NoError(t, resolveBounceMailboxSecrets(updated, existing))
		assert.Empty(t, updated.EmailProvider.SMTP.EncryptedBounceMailboxUsername)
	})
}

// A mailbox switched off keeps no credentials: an update that clears the host drops the stored
// ones and any the client sent, plaintext or encrypted.
func TestUpdateIntegration_SwitchedOffBounceMailboxKeepsNoCredentials(t *testing.T) {
	for _, stored := range []domain.EmailProvider{storedBasicMailbox(t), storedOAuth2Mailbox(t, "google")} {
		t.Run(stored.SMTP.BounceMailboxAuthType, func(t *testing.T) {
			in := editOf(stored)
			in.SMTP.BounceMailboxHost = ""
			in.SMTP.BounceMailboxUsername = "bounce@a.example"
			in.SMTP.BounceMailboxPassword = "typed-password"
			in.SMTP.BounceMailboxOAuth2ClientSecret = "typed-client-secret"
			in.SMTP.EncryptedBounceMailboxOAuth2RefreshToken = stored.SMTP.EncryptedBounceMailboxOAuth2RefreshToken
			got, err := updateFromBody(t, stored, in)
			require.NoError(t, err)

			smtp := got.EmailProvider.SMTP
			assert.Empty(t, smtp.BounceMailboxUsername)
			assert.Empty(t, smtp.BounceMailboxPassword)
			assert.Empty(t, smtp.BounceMailboxOAuth2ClientSecret)
			assert.Empty(t, smtp.BounceMailboxOAuth2RefreshToken)
			assert.Empty(t, smtp.EncryptedBounceMailboxUsername)
			assert.Empty(t, smtp.EncryptedBounceMailboxPassword)
			assert.Empty(t, smtp.EncryptedBounceMailboxOAuth2ClientSecret)
			assert.Empty(t, smtp.EncryptedBounceMailboxOAuth2RefreshToken)
		})
	}
}
