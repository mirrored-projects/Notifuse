package domain_test

import (
	"encoding/json"
	"testing"

	"github.com/Notifuse/notifuse/internal/domain"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSMTPSettings_EncryptDecryptUsername(t *testing.T) {
	passphrase := "test-passphrase"
	username := "user@example.com"

	settings := domain.SMTPSettings{
		Host:     "smtp.example.com",
		Port:     587,
		Username: username,
		Password: "test-password",
		UseTLS:   true,
	}

	// Test encryption
	err := settings.EncryptUsername(passphrase)
	require.NoError(t, err)
	assert.NotEmpty(t, settings.EncryptedUsername)
	assert.Equal(t, username, settings.Username) // Original username should be unchanged

	// Save encrypted username
	encryptedUsername := settings.EncryptedUsername

	// Test decryption
	settings.Username = "" // Clear username
	err = settings.DecryptUsername(passphrase)
	require.NoError(t, err)
	assert.Equal(t, username, settings.Username)

	// Test decryption with wrong passphrase
	settings.Username = "" // Clear username
	settings.EncryptedUsername = encryptedUsername
	err = settings.DecryptUsername("wrong-passphrase")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "failed to decrypt SMTP username")
}

func TestSMTPSettings_EncryptDecryptPassword(t *testing.T) {
	passphrase := "test-passphrase"
	password := "test-password"

	settings := domain.SMTPSettings{
		Host:     "smtp.example.com",
		Port:     587,
		Username: "user@example.com",
		Password: password,
		UseTLS:   true,
	}

	// Test encryption
	err := settings.EncryptPassword(passphrase)
	require.NoError(t, err)
	assert.NotEmpty(t, settings.EncryptedPassword)
	assert.Equal(t, password, settings.Password) // Original password should be unchanged

	// Save encrypted password
	encryptedPassword := settings.EncryptedPassword

	// Test decryption
	settings.Password = "" // Clear password
	err = settings.DecryptPassword(passphrase)
	require.NoError(t, err)
	assert.Equal(t, password, settings.Password)

	// Test decryption with wrong passphrase
	settings.Password = "" // Clear password
	settings.EncryptedPassword = encryptedPassword
	err = settings.DecryptPassword("wrong-passphrase")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "failed to decrypt SMTP password")
}

// We need to test edge cases for passphrase encryption
func TestSMTPSettings_PassphraseEdgeCases(t *testing.T) {
	// Following pattern from TestEncryptDecrypt_PassphraseEdgeCases
	t.Run("Empty vs non-empty passphrase", func(t *testing.T) {
		// Encrypt with empty passphrase
		emptyPassphrase := ""
		nonEmptyPassphrase := "test-passphrase"

		smtp1 := domain.SMTPSettings{
			Password: "test-password",
		}

		smtp2 := domain.SMTPSettings{
			Password: "test-password",
		}

		// Encrypt both with different passphrases
		err1 := smtp1.EncryptPassword(emptyPassphrase)
		err2 := smtp2.EncryptPassword(nonEmptyPassphrase)

		// Both should succeed
		assert.NoError(t, err1)
		assert.NoError(t, err2)

		// But they should produce different encrypted values
		assert.NotEqual(t, smtp1.EncryptedPassword, smtp2.EncryptedPassword)

		// Decrypt with wrong passphrase should fail
		smtp1.Password = ""
		err := smtp1.DecryptPassword(nonEmptyPassphrase)
		assert.Error(t, err)
	})

	t.Run("Very long passphrase", func(t *testing.T) {
		// Using a valid long passphrase should still work
		longPassphrase := string(make([]byte, 1000))
		for i := range longPassphrase {
			longPassphrase = longPassphrase[:i] + "a" + longPassphrase[i+1:]
		}

		smtp := domain.SMTPSettings{
			Password: "test-password",
		}

		// Should still work with a long passphrase
		err := smtp.EncryptPassword(longPassphrase)
		assert.NoError(t, err)

		// Should be able to decrypt with the same long passphrase
		originalPassword := smtp.Password
		smtp.Password = ""
		err = smtp.DecryptPassword(longPassphrase)
		assert.NoError(t, err)
		assert.Equal(t, originalPassword, smtp.Password)
	})
}

func TestSMTPSettings_Validate(t *testing.T) {
	passphrase := "test-passphrase"

	tests := []struct {
		name     string
		settings domain.SMTPSettings
		wantErr  bool
		errMsg   string
	}{
		{
			name: "valid settings",
			settings: domain.SMTPSettings{
				Host:     "smtp.example.com",
				Port:     587,
				Username: "user@example.com",
				Password: "password",
				UseTLS:   true,
			},
			wantErr: false,
		},
		{
			name: "missing host",
			settings: domain.SMTPSettings{
				Port:     587,
				Username: "user@example.com",
				Password: "password",
				UseTLS:   true,
			},
			wantErr: true,
			errMsg:  "host is required",
		},
		{
			name: "invalid port (zero)",
			settings: domain.SMTPSettings{
				Host:     "smtp.example.com",
				Port:     0,
				Username: "user@example.com",
				Password: "password",
				UseTLS:   true,
			},
			wantErr: true,
			errMsg:  "invalid port number",
		},
		{
			name: "invalid port (negative)",
			settings: domain.SMTPSettings{
				Host:     "smtp.example.com",
				Port:     -1,
				Username: "user@example.com",
				Password: "password",
				UseTLS:   true,
			},
			wantErr: true,
			errMsg:  "invalid port number",
		},
		{
			name: "missing username (should be valid - username is optional)",
			settings: domain.SMTPSettings{
				Host:     "smtp.example.com",
				Port:     587,
				Username: "",
				Password: "password",
				UseTLS:   true,
			},
			wantErr: false,
		},
		{
			name: "invalid port (too large)",
			settings: domain.SMTPSettings{
				Host:     "smtp.example.com",
				Port:     70000,
				Username: "user@example.com",
				Password: "password",
				UseTLS:   true,
			},
			wantErr: true,
			errMsg:  "invalid port number",
		},
		{
			name: "missing username (should be valid - username is optional)",
			settings: domain.SMTPSettings{
				Host:     "smtp.example.com",
				Port:     587,
				Password: "password",
				UseTLS:   true,
			},
			wantErr: false,
		},
		{
			name: "empty password",
			settings: domain.SMTPSettings{
				Host:     "smtp.example.com",
				Port:     587,
				Username: "user@example.com",
				Password: "",
				UseTLS:   true,
			},
			wantErr: false, // Empty password is allowed
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.settings.Validate(passphrase)
			if tt.wantErr {
				assert.Error(t, err)
				if tt.errMsg != "" {
					assert.Contains(t, err.Error(), tt.errMsg)
				}
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

// ============================================================================
// OAuth2 Authentication Tests
// ============================================================================

func TestSMTPSettings_OAuth2_Validation(t *testing.T) {
	passphrase := "test-passphrase"

	tests := []struct {
		name     string
		settings domain.SMTPSettings
		wantErr  bool
		errMsg   string
	}{
		{
			name: "valid OAuth2 Microsoft settings",
			settings: domain.SMTPSettings{
				Host:               "smtp.office365.com",
				Port:               587,
				UseTLS:             true,
				AuthType:           "oauth2",
				OAuth2Provider:     "microsoft",
				OAuth2TenantID:     "tenant-123",
				OAuth2ClientID:     "client-123",
				OAuth2ClientSecret: "secret-123",
				// Username is no longer required for OAuth2 - sender email is used in XOAUTH2
			},
			wantErr: false,
		},
		{
			name: "valid OAuth2 Google settings",
			settings: domain.SMTPSettings{
				Host:               "smtp.gmail.com",
				Port:               587,
				UseTLS:             true,
				AuthType:           "oauth2",
				OAuth2Provider:     "google",
				OAuth2ClientID:     "client-123",
				OAuth2ClientSecret: "secret-123",
				OAuth2RefreshToken: "refresh-token-123",
				// Username is no longer required for OAuth2 - sender email is used in XOAUTH2
			},
			wantErr: false,
		},
		{
			name: "OAuth2 missing provider",
			settings: domain.SMTPSettings{
				Host:               "smtp.example.com",
				Port:               587,
				UseTLS:             true,
				AuthType:           "oauth2",
				OAuth2Provider:     "", // Missing
				OAuth2ClientID:     "client-123",
				OAuth2ClientSecret: "secret-123",
				Username:           "user@example.com",
			},
			wantErr: true,
			errMsg:  "oauth2_provider is required",
		},
		{
			name: "OAuth2 invalid provider",
			settings: domain.SMTPSettings{
				Host:               "smtp.example.com",
				Port:               587,
				UseTLS:             true,
				AuthType:           "oauth2",
				OAuth2Provider:     "invalid",
				OAuth2ClientID:     "client-123",
				OAuth2ClientSecret: "secret-123",
				Username:           "user@example.com",
			},
			wantErr: true,
			errMsg:  "oauth2_provider must be 'microsoft' or 'google'",
		},
		{
			name: "OAuth2 missing client ID",
			settings: domain.SMTPSettings{
				Host:               "smtp.office365.com",
				Port:               587,
				UseTLS:             true,
				AuthType:           "oauth2",
				OAuth2Provider:     "microsoft",
				OAuth2TenantID:     "tenant-123",
				OAuth2ClientID:     "", // Missing
				OAuth2ClientSecret: "secret-123",
				Username:           "user@example.com",
			},
			wantErr: true,
			errMsg:  "oauth2_client_id is required",
		},
		{
			name: "OAuth2 missing client secret",
			settings: domain.SMTPSettings{
				Host:               "smtp.office365.com",
				Port:               587,
				UseTLS:             true,
				AuthType:           "oauth2",
				OAuth2Provider:     "microsoft",
				OAuth2TenantID:     "tenant-123",
				OAuth2ClientID:     "client-123",
				OAuth2ClientSecret: "", // Missing
				Username:           "user@example.com",
			},
			wantErr: true,
			errMsg:  "oauth2_client_secret is required",
		},
		{
			name: "OAuth2 Microsoft missing tenant ID",
			settings: domain.SMTPSettings{
				Host:               "smtp.office365.com",
				Port:               587,
				UseTLS:             true,
				AuthType:           "oauth2",
				OAuth2Provider:     "microsoft",
				OAuth2TenantID:     "", // Missing for Microsoft
				OAuth2ClientID:     "client-123",
				OAuth2ClientSecret: "secret-123",
				Username:           "user@example.com",
			},
			wantErr: true,
			errMsg:  "oauth2_tenant_id is required for Microsoft",
		},
		{
			name: "OAuth2 Google missing refresh token",
			settings: domain.SMTPSettings{
				Host:               "smtp.gmail.com",
				Port:               587,
				UseTLS:             true,
				AuthType:           "oauth2",
				OAuth2Provider:     "google",
				OAuth2ClientID:     "client-123",
				OAuth2ClientSecret: "secret-123",
				OAuth2RefreshToken: "", // Missing for Google
				Username:           "user@gmail.com",
			},
			wantErr: true,
			errMsg:  "oauth2_refresh_token is required for Google",
		},
		{
			name: "OAuth2 without username is valid (username no longer required)",
			settings: domain.SMTPSettings{
				Host:               "smtp.office365.com",
				Port:               587,
				UseTLS:             true,
				AuthType:           "oauth2",
				OAuth2Provider:     "microsoft",
				OAuth2TenantID:     "tenant-123",
				OAuth2ClientID:     "client-123",
				OAuth2ClientSecret: "secret-123",
				Username:           "", // Username is no longer required - sender email is used in XOAUTH2
			},
			wantErr: false,
		},
		{
			name: "basic auth type still works",
			settings: domain.SMTPSettings{
				Host:     "smtp.example.com",
				Port:     587,
				Username: "user@example.com",
				Password: "password",
				UseTLS:   true,
				AuthType: "basic",
			},
			wantErr: false,
		},
		{
			name: "empty auth type defaults to basic (backward compatible)",
			settings: domain.SMTPSettings{
				Host:     "smtp.example.com",
				Port:     587,
				Username: "user@example.com",
				Password: "password",
				UseTLS:   true,
				AuthType: "", // Empty should default to basic
			},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.settings.Validate(passphrase)
			if tt.wantErr {
				assert.Error(t, err)
				if tt.errMsg != "" {
					assert.Contains(t, err.Error(), tt.errMsg)
				}
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestSMTPSettings_EncryptDecryptOAuth2ClientSecret(t *testing.T) {
	passphrase := "test-passphrase"
	clientSecret := "my-super-secret-client-secret"

	settings := domain.SMTPSettings{
		Host:               "smtp.office365.com",
		Port:               587,
		UseTLS:             true,
		AuthType:           "oauth2",
		OAuth2Provider:     "microsoft",
		OAuth2TenantID:     "tenant-123",
		OAuth2ClientID:     "client-123",
		OAuth2ClientSecret: clientSecret,
		Username:           "user@example.com",
	}

	// Test encryption
	err := settings.EncryptOAuth2ClientSecret(passphrase)
	require.NoError(t, err)
	assert.NotEmpty(t, settings.EncryptedOAuth2ClientSecret)
	assert.Equal(t, clientSecret, settings.OAuth2ClientSecret) // Original should be unchanged

	// Save encrypted value
	encryptedSecret := settings.EncryptedOAuth2ClientSecret

	// Test decryption
	settings.OAuth2ClientSecret = "" // Clear secret
	err = settings.DecryptOAuth2ClientSecret(passphrase)
	require.NoError(t, err)
	assert.Equal(t, clientSecret, settings.OAuth2ClientSecret)

	// Test decryption with wrong passphrase
	settings.OAuth2ClientSecret = ""
	settings.EncryptedOAuth2ClientSecret = encryptedSecret
	err = settings.DecryptOAuth2ClientSecret("wrong-passphrase")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "failed to decrypt OAuth2 client secret")
}

func TestSMTPSettings_EncryptDecryptOAuth2RefreshToken(t *testing.T) {
	passphrase := "test-passphrase"
	refreshToken := "my-refresh-token"

	settings := domain.SMTPSettings{
		Host:               "smtp.gmail.com",
		Port:               587,
		UseTLS:             true,
		AuthType:           "oauth2",
		OAuth2Provider:     "google",
		OAuth2ClientID:     "client-123",
		OAuth2ClientSecret: "secret-123",
		OAuth2RefreshToken: refreshToken,
		Username:           "user@gmail.com",
	}

	// Test encryption
	err := settings.EncryptOAuth2RefreshToken(passphrase)
	require.NoError(t, err)
	assert.NotEmpty(t, settings.EncryptedOAuth2RefreshToken)
	assert.Equal(t, refreshToken, settings.OAuth2RefreshToken) // Original should be unchanged

	// Save encrypted value
	encryptedToken := settings.EncryptedOAuth2RefreshToken

	// Test decryption
	settings.OAuth2RefreshToken = "" // Clear token
	err = settings.DecryptOAuth2RefreshToken(passphrase)
	require.NoError(t, err)
	assert.Equal(t, refreshToken, settings.OAuth2RefreshToken)

	// Test decryption with wrong passphrase
	settings.OAuth2RefreshToken = ""
	settings.EncryptedOAuth2RefreshToken = encryptedToken
	err = settings.DecryptOAuth2RefreshToken("wrong-passphrase")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "failed to decrypt OAuth2 refresh token")
}

func TestSMTPSettings_OAuth2_EncryptionInValidate(t *testing.T) {
	passphrase := "test-passphrase"

	// Test Microsoft OAuth2 encryption during validation
	t.Run("Microsoft OAuth2 secrets encrypted", func(t *testing.T) {
		settings := domain.SMTPSettings{
			Host:               "smtp.office365.com",
			Port:               587,
			UseTLS:             true,
			AuthType:           "oauth2",
			OAuth2Provider:     "microsoft",
			OAuth2TenantID:     "tenant-123",
			OAuth2ClientID:     "client-123",
			OAuth2ClientSecret: "secret-123",
			// Username is no longer required for OAuth2
		}

		err := settings.Validate(passphrase)
		require.NoError(t, err)

		// Client secret should be encrypted
		assert.NotEmpty(t, settings.EncryptedOAuth2ClientSecret)
	})

	// Test Google OAuth2 encryption during validation
	t.Run("Google OAuth2 secrets encrypted", func(t *testing.T) {
		settings := domain.SMTPSettings{
			Host:               "smtp.gmail.com",
			Port:               587,
			UseTLS:             true,
			AuthType:           "oauth2",
			OAuth2Provider:     "google",
			OAuth2ClientID:     "client-123",
			OAuth2ClientSecret: "secret-123",
			OAuth2RefreshToken: "refresh-123",
			// Username is no longer required for OAuth2
		}

		err := settings.Validate(passphrase)
		require.NoError(t, err)

		// Both client secret and refresh token should be encrypted
		assert.NotEmpty(t, settings.EncryptedOAuth2ClientSecret)
		assert.NotEmpty(t, settings.EncryptedOAuth2RefreshToken)
	})
}

func TestSMTPWebhookPayload(t *testing.T) {
	// Test struct mapping with JSON
	payload := domain.SMTPWebhookPayload{
		Event:          "bounce",
		Timestamp:      "2023-01-01T12:00:00Z",
		MessageID:      "test-message-id",
		Recipient:      "recipient@example.com",
		Metadata:       map[string]string{"key1": "value1", "key2": "value2"},
		Tags:           []string{"tag1", "tag2"},
		Reason:         "mailbox full",
		Description:    "The recipient's mailbox is full",
		BounceCategory: "soft_bounce",
		DiagnosticCode: "452 4.2.2 The email account is over quota",
		ComplaintType:  "",
	}

	// Convert to JSON and back
	jsonData, err := json.Marshal(payload)
	require.NoError(t, err)

	var decodedPayload domain.SMTPWebhookPayload
	err = json.Unmarshal(jsonData, &decodedPayload)
	require.NoError(t, err)

	// Verify all fields are correctly mapped
	assert.Equal(t, payload.Event, decodedPayload.Event)
	assert.Equal(t, payload.Timestamp, decodedPayload.Timestamp)
	assert.Equal(t, payload.MessageID, decodedPayload.MessageID)
	assert.Equal(t, payload.Recipient, decodedPayload.Recipient)
	assert.Equal(t, payload.Metadata, decodedPayload.Metadata)
	assert.Equal(t, payload.Tags, decodedPayload.Tags)
	assert.Equal(t, payload.Reason, decodedPayload.Reason)
	assert.Equal(t, payload.Description, decodedPayload.Description)
	assert.Equal(t, payload.BounceCategory, decodedPayload.BounceCategory)
	assert.Equal(t, payload.DiagnosticCode, decodedPayload.DiagnosticCode)
	assert.Equal(t, payload.ComplaintType, decodedPayload.ComplaintType)
}

// Bounce mailbox tests

func TestSMTPSettings_HasBounceMailbox(t *testing.T) {
	s := &domain.SMTPSettings{}
	assert.False(t, s.HasBounceMailbox())

	s.BounceMailboxHost = "imap.example.com"
	assert.True(t, s.HasBounceMailbox())
}

func TestSMTPSettings_EncryptDecryptBounceMailboxUsername(t *testing.T) {
	passphrase := "test-passphrase"
	username := "bounce@example.com"

	settings := &domain.SMTPSettings{
		BounceMailboxUsername: username,
	}

	err := settings.EncryptBounceMailboxUsername(passphrase)
	require.NoError(t, err)
	assert.NotEmpty(t, settings.EncryptedBounceMailboxUsername)

	settings.BounceMailboxUsername = ""
	err = settings.DecryptBounceMailboxUsername(passphrase)
	require.NoError(t, err)
	assert.Equal(t, username, settings.BounceMailboxUsername)

	// Wrong passphrase
	settings.BounceMailboxUsername = ""
	err = settings.DecryptBounceMailboxUsername("wrong")
	assert.Error(t, err)
}

func TestSMTPSettings_EncryptDecryptBounceMailboxPassword(t *testing.T) {
	passphrase := "test-passphrase"
	password := "bounce-secret"

	settings := &domain.SMTPSettings{
		BounceMailboxPassword: password,
	}

	err := settings.EncryptBounceMailboxPassword(passphrase)
	require.NoError(t, err)
	assert.NotEmpty(t, settings.EncryptedBounceMailboxPassword)

	settings.BounceMailboxPassword = ""
	err = settings.DecryptBounceMailboxPassword(passphrase)
	require.NoError(t, err)
	assert.Equal(t, password, settings.BounceMailboxPassword)

	// Wrong passphrase
	settings.BounceMailboxPassword = ""
	err = settings.DecryptBounceMailboxPassword("wrong")
	assert.Error(t, err)
}

func TestSMTPSettings_ValidateBounceMailbox(t *testing.T) {
	passphrase := "test-passphrase"

	t.Run("valid basic auth config", func(t *testing.T) {
		s := &domain.SMTPSettings{
			BounceMailboxHost:     "imap.example.com",
			BounceMailboxPort:     993,
			BounceMailboxUsername: "bounce@example.com",
			BounceMailboxPassword: "secret",
		}
		err := s.ValidateBounceMailbox(passphrase)
		require.NoError(t, err)
		assert.Equal(t, "INBOX", s.BounceMailboxFolder)
		assert.Equal(t, 5, s.BounceMailboxPollIntervalMins)
		assert.NotEmpty(t, s.EncryptedBounceMailboxUsername)
		assert.NotEmpty(t, s.EncryptedBounceMailboxPassword)
	})

	t.Run("missing username basic auth", func(t *testing.T) {
		s := &domain.SMTPSettings{
			BounceMailboxHost:     "imap.example.com",
			BounceMailboxPassword: "secret",
		}
		err := s.ValidateBounceMailbox(passphrase)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "username is required")
	})

	t.Run("missing password basic auth", func(t *testing.T) {
		s := &domain.SMTPSettings{
			BounceMailboxHost:     "imap.example.com",
			BounceMailboxUsername: "user",
		}
		err := s.ValidateBounceMailbox(passphrase)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "password is required")
	})

	t.Run("defaults applied", func(t *testing.T) {
		s := &domain.SMTPSettings{
			BounceMailboxHost:     "imap.example.com",
			BounceMailboxUsername: "user",
			BounceMailboxPassword: "pass",
			BounceMailboxPort:     0,
		}
		err := s.ValidateBounceMailbox(passphrase)
		require.NoError(t, err)
		assert.Equal(t, 993, s.BounceMailboxPort)
		assert.Equal(t, "INBOX", s.BounceMailboxFolder)
		assert.Equal(t, 5, s.BounceMailboxPollIntervalMins)
	})

	t.Run("custom folder and interval", func(t *testing.T) {
		s := &domain.SMTPSettings{
			BounceMailboxHost:            "imap.example.com",
			BounceMailboxUsername:        "user",
			BounceMailboxPassword:        "pass",
			BounceMailboxFolder:          "Bounces",
			BounceMailboxPollIntervalMins: 10,
		}
		err := s.ValidateBounceMailbox(passphrase)
		require.NoError(t, err)
		assert.Equal(t, "Bounces", s.BounceMailboxFolder)
		assert.Equal(t, 10, s.BounceMailboxPollIntervalMins)
	})

	// OAuth2 bounce mailbox tests
	t.Run("valid OAuth2 Microsoft config", func(t *testing.T) {
		s := &domain.SMTPSettings{
			BounceMailboxHost:                "outlook.office365.com",
			BounceMailboxPort:                993,
			BounceMailboxAuthType:            "oauth2",
			BounceMailboxUsername:            "bounce@company.com",
			BounceMailboxOAuth2Provider:      "microsoft",
			BounceMailboxOAuth2TenantID:      "tenant-123",
			BounceMailboxOAuth2ClientID:      "client-123",
			BounceMailboxOAuth2ClientSecret:  "secret-123",
		}
		err := s.ValidateBounceMailbox(passphrase)
		require.NoError(t, err)
		assert.NotEmpty(t, s.EncryptedBounceMailboxUsername)
		assert.NotEmpty(t, s.EncryptedBounceMailboxOAuth2ClientSecret)
	})

	t.Run("valid OAuth2 Google config", func(t *testing.T) {
		s := &domain.SMTPSettings{
			BounceMailboxHost:                "imap.gmail.com",
			BounceMailboxPort:                993,
			BounceMailboxAuthType:            "oauth2",
			BounceMailboxUsername:            "bounce@company.com",
			BounceMailboxOAuth2Provider:      "google",
			BounceMailboxOAuth2ClientID:      "client-123",
			BounceMailboxOAuth2ClientSecret:  "secret-123",
			BounceMailboxOAuth2RefreshToken:  "refresh-123",
		}
		err := s.ValidateBounceMailbox(passphrase)
		require.NoError(t, err)
		assert.NotEmpty(t, s.EncryptedBounceMailboxUsername)
		assert.NotEmpty(t, s.EncryptedBounceMailboxOAuth2ClientSecret)
		assert.NotEmpty(t, s.EncryptedBounceMailboxOAuth2RefreshToken)
	})

	t.Run("OAuth2 missing provider", func(t *testing.T) {
		s := &domain.SMTPSettings{
			BounceMailboxHost:                "imap.example.com",
			BounceMailboxAuthType:            "oauth2",
			BounceMailboxUsername:            "user@example.com",
			BounceMailboxOAuth2ClientID:      "client-123",
			BounceMailboxOAuth2ClientSecret:  "secret-123",
		}
		err := s.ValidateBounceMailbox(passphrase)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "oauth2_provider is required")
	})

	t.Run("OAuth2 invalid provider", func(t *testing.T) {
		s := &domain.SMTPSettings{
			BounceMailboxHost:                "imap.example.com",
			BounceMailboxAuthType:            "oauth2",
			BounceMailboxUsername:            "user@example.com",
			BounceMailboxOAuth2Provider:      "invalid",
			BounceMailboxOAuth2ClientID:      "client-123",
			BounceMailboxOAuth2ClientSecret:  "secret-123",
		}
		err := s.ValidateBounceMailbox(passphrase)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "must be 'microsoft' or 'google'")
	})

	t.Run("OAuth2 missing client ID", func(t *testing.T) {
		s := &domain.SMTPSettings{
			BounceMailboxHost:                "imap.example.com",
			BounceMailboxAuthType:            "oauth2",
			BounceMailboxUsername:            "user@example.com",
			BounceMailboxOAuth2Provider:      "microsoft",
			BounceMailboxOAuth2TenantID:      "tenant-123",
			BounceMailboxOAuth2ClientSecret:  "secret-123",
		}
		err := s.ValidateBounceMailbox(passphrase)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "oauth2_client_id is required")
	})

	t.Run("OAuth2 missing client secret", func(t *testing.T) {
		s := &domain.SMTPSettings{
			BounceMailboxHost:                "imap.example.com",
			BounceMailboxAuthType:            "oauth2",
			BounceMailboxUsername:            "user@example.com",
			BounceMailboxOAuth2Provider:      "microsoft",
			BounceMailboxOAuth2TenantID:      "tenant-123",
			BounceMailboxOAuth2ClientID:      "client-123",
		}
		err := s.ValidateBounceMailbox(passphrase)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "oauth2_client_secret is required")
	})

	t.Run("OAuth2 missing username", func(t *testing.T) {
		s := &domain.SMTPSettings{
			BounceMailboxHost:                "imap.example.com",
			BounceMailboxAuthType:            "oauth2",
			BounceMailboxOAuth2Provider:      "microsoft",
			BounceMailboxOAuth2TenantID:      "tenant-123",
			BounceMailboxOAuth2ClientID:      "client-123",
			BounceMailboxOAuth2ClientSecret:  "secret-123",
		}
		err := s.ValidateBounceMailbox(passphrase)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "username (email) is required")
	})

	t.Run("OAuth2 Microsoft missing tenant ID", func(t *testing.T) {
		s := &domain.SMTPSettings{
			BounceMailboxHost:                "imap.example.com",
			BounceMailboxAuthType:            "oauth2",
			BounceMailboxUsername:            "user@example.com",
			BounceMailboxOAuth2Provider:      "microsoft",
			BounceMailboxOAuth2ClientID:      "client-123",
			BounceMailboxOAuth2ClientSecret:  "secret-123",
		}
		err := s.ValidateBounceMailbox(passphrase)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "oauth2_tenant_id is required for Microsoft")
	})

	t.Run("OAuth2 Google missing refresh token", func(t *testing.T) {
		s := &domain.SMTPSettings{
			BounceMailboxHost:                "imap.example.com",
			BounceMailboxAuthType:            "oauth2",
			BounceMailboxUsername:            "user@example.com",
			BounceMailboxOAuth2Provider:      "google",
			BounceMailboxOAuth2ClientID:      "client-123",
			BounceMailboxOAuth2ClientSecret:  "secret-123",
		}
		err := s.ValidateBounceMailbox(passphrase)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "oauth2_refresh_token is required for Google")
	})
}

func TestSMTPSettings_EncryptDecryptBounceMailboxOAuth2ClientSecret(t *testing.T) {
	passphrase := "test-passphrase"
	clientSecret := "bounce-oauth2-secret"

	settings := &domain.SMTPSettings{
		BounceMailboxOAuth2ClientSecret: clientSecret,
	}

	err := settings.EncryptBounceMailboxOAuth2ClientSecret(passphrase)
	require.NoError(t, err)
	assert.NotEmpty(t, settings.EncryptedBounceMailboxOAuth2ClientSecret)

	settings.BounceMailboxOAuth2ClientSecret = ""
	err = settings.DecryptBounceMailboxOAuth2ClientSecret(passphrase)
	require.NoError(t, err)
	assert.Equal(t, clientSecret, settings.BounceMailboxOAuth2ClientSecret)

	// Wrong passphrase
	settings.BounceMailboxOAuth2ClientSecret = ""
	err = settings.DecryptBounceMailboxOAuth2ClientSecret("wrong")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "failed to decrypt bounce mailbox OAuth2 client secret")
}

func TestSMTPSettings_EncryptDecryptBounceMailboxOAuth2RefreshToken(t *testing.T) {
	passphrase := "test-passphrase"
	refreshToken := "bounce-oauth2-refresh-token"

	settings := &domain.SMTPSettings{
		BounceMailboxOAuth2RefreshToken: refreshToken,
	}

	err := settings.EncryptBounceMailboxOAuth2RefreshToken(passphrase)
	require.NoError(t, err)
	assert.NotEmpty(t, settings.EncryptedBounceMailboxOAuth2RefreshToken)

	settings.BounceMailboxOAuth2RefreshToken = ""
	err = settings.DecryptBounceMailboxOAuth2RefreshToken(passphrase)
	require.NoError(t, err)
	assert.Equal(t, refreshToken, settings.BounceMailboxOAuth2RefreshToken)

	// Wrong passphrase
	settings.BounceMailboxOAuth2RefreshToken = ""
	err = settings.DecryptBounceMailboxOAuth2RefreshToken("wrong")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "failed to decrypt bounce mailbox OAuth2 refresh token")
}

func TestSMTPSettings_Validate_WithBounceMailbox(t *testing.T) {
	passphrase := "test-passphrase"

	t.Run("valid SMTP with bounce mailbox basic auth", func(t *testing.T) {
		s := &domain.SMTPSettings{
			Host:                  "smtp.example.com",
			Port:                  587,
			BounceMailboxHost:     "imap.example.com",
			BounceMailboxUsername: "bounce@example.com",
			BounceMailboxPassword: "secret",
		}
		err := s.Validate(passphrase)
		require.NoError(t, err)
		assert.NotEmpty(t, s.EncryptedBounceMailboxUsername)
	})

	t.Run("valid SMTP with bounce mailbox OAuth2", func(t *testing.T) {
		s := &domain.SMTPSettings{
			Host:                             "smtp.office365.com",
			Port:                             587,
			AuthType:                         "oauth2",
			OAuth2Provider:                   "microsoft",
			OAuth2TenantID:                   "tenant-123",
			OAuth2ClientID:                   "client-123",
			OAuth2ClientSecret:               "secret-123",
			BounceMailboxHost:                "outlook.office365.com",
			BounceMailboxAuthType:            "oauth2",
			BounceMailboxUsername:            "bounce@company.com",
			BounceMailboxOAuth2Provider:      "microsoft",
			BounceMailboxOAuth2TenantID:      "tenant-123",
			BounceMailboxOAuth2ClientID:      "client-123",
			BounceMailboxOAuth2ClientSecret:  "secret-123",
		}
		err := s.Validate(passphrase)
		require.NoError(t, err)
		assert.NotEmpty(t, s.EncryptedBounceMailboxOAuth2ClientSecret)
	})

	t.Run("valid SMTP without bounce mailbox", func(t *testing.T) {
		s := &domain.SMTPSettings{
			Host: "smtp.example.com",
			Port: 587,
		}
		err := s.Validate(passphrase)
		require.NoError(t, err)
	})

	t.Run("invalid bounce mailbox in valid SMTP", func(t *testing.T) {
		s := &domain.SMTPSettings{
			Host:              "smtp.example.com",
			Port:              587,
			BounceMailboxHost: "imap.example.com",
			// Missing username/password
		}
		err := s.Validate(passphrase)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "username is required")
	})

	t.Run("bounce address field preserved", func(t *testing.T) {
		s := &domain.SMTPSettings{
			Host:          "smtp.example.com",
			Port:          587,
			BounceAddress: "bounce@example.com",
		}
		err := s.Validate(passphrase)
		require.NoError(t, err)
		assert.Equal(t, "bounce@example.com", s.BounceAddress)
	})
}

// An edit that leaves a secret blank gets the stored ciphertext back from the service
// layer (service/bounce_mailbox_secrets.go), never from the client. Validation must accept
// it, and the stored secret must survive the save.
func TestSMTPSettings_ValidateBounceMailbox_KeepsStoredSecrets(t *testing.T) {
	passphrase := "test-passphrase"

	t.Run("basic auth: blank password with stored ciphertext", func(t *testing.T) {
		stored := &domain.SMTPSettings{BounceMailboxPassword: "imap-secret"}
		require.NoError(t, stored.EncryptBounceMailboxPassword(passphrase))

		s := &domain.SMTPSettings{
			BounceMailboxHost:              "imap.example.com",
			BounceMailboxUsername:          "bounce@example.com",
			EncryptedBounceMailboxPassword: stored.EncryptedBounceMailboxPassword,
		}
		require.NoError(t, s.ValidateBounceMailbox(passphrase))
		assert.Equal(t, stored.EncryptedBounceMailboxPassword, s.EncryptedBounceMailboxPassword,
			"a blank password must not overwrite the stored ciphertext")
		require.NoError(t, s.DecryptBounceMailboxPassword(passphrase))
		assert.Equal(t, "imap-secret", s.BounceMailboxPassword)
	})

	t.Run("basic auth: a new password replaces the stored one", func(t *testing.T) {
		s := &domain.SMTPSettings{
			BounceMailboxHost:              "imap.example.com",
			BounceMailboxUsername:          "bounce@example.com",
			BounceMailboxPassword:          "rotated",
			EncryptedBounceMailboxPassword: "old-ciphertext",
		}
		require.NoError(t, s.ValidateBounceMailbox(passphrase))
		assert.NotEqual(t, "old-ciphertext", s.EncryptedBounceMailboxPassword)
		require.NoError(t, s.DecryptBounceMailboxPassword(passphrase))
		assert.Equal(t, "rotated", s.BounceMailboxPassword)
	})

	t.Run("OAuth2 Google: blank secrets with stored ciphertext", func(t *testing.T) {
		stored := &domain.SMTPSettings{
			BounceMailboxOAuth2ClientSecret: "client-secret",
			BounceMailboxOAuth2RefreshToken: "refresh-token",
		}
		require.NoError(t, stored.EncryptBounceMailboxOAuth2ClientSecret(passphrase))
		require.NoError(t, stored.EncryptBounceMailboxOAuth2RefreshToken(passphrase))

		s := &domain.SMTPSettings{
			BounceMailboxHost:                        "imap.gmail.com",
			BounceMailboxAuthType:                    "oauth2",
			BounceMailboxUsername:                    "bounce@company.com",
			BounceMailboxOAuth2Provider:              "google",
			BounceMailboxOAuth2ClientID:              "client-123",
			EncryptedBounceMailboxOAuth2ClientSecret: stored.EncryptedBounceMailboxOAuth2ClientSecret,
			EncryptedBounceMailboxOAuth2RefreshToken: stored.EncryptedBounceMailboxOAuth2RefreshToken,
		}
		require.NoError(t, s.ValidateBounceMailbox(passphrase))
		assert.Equal(t, stored.EncryptedBounceMailboxOAuth2ClientSecret, s.EncryptedBounceMailboxOAuth2ClientSecret)
		assert.Equal(t, stored.EncryptedBounceMailboxOAuth2RefreshToken, s.EncryptedBounceMailboxOAuth2RefreshToken)
	})

	t.Run("OAuth2 Microsoft: neither secret nor ciphertext is refused", func(t *testing.T) {
		s := &domain.SMTPSettings{
			BounceMailboxHost:           "outlook.office365.com",
			BounceMailboxAuthType:       "oauth2",
			BounceMailboxUsername:       "bounce@company.com",
			BounceMailboxOAuth2Provider: "microsoft",
			BounceMailboxOAuth2TenantID: "tenant-123",
			BounceMailboxOAuth2ClientID: "client-123",
		}
		err := s.ValidateBounceMailbox(passphrase)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "oauth2_client_secret is required")
	})
}

// The bounce mailbox OAuth2 secrets are stored encrypted only, and come back in
// clear on load, as every other SMTP credential does.
func TestEmailProvider_EncryptDecryptBounceMailboxOAuth2Secrets(t *testing.T) {
	passphrase := "test-passphrase"
	e := &domain.EmailProvider{
		Kind: domain.EmailProviderKindSMTP,
		SMTP: &domain.SMTPSettings{
			Host:                            "smtp.example.com",
			Port:                            587,
			BounceMailboxHost:               "imap.gmail.com",
			BounceMailboxOAuth2ClientSecret: "client-secret",
			BounceMailboxOAuth2RefreshToken: "refresh-token",
		},
	}

	require.NoError(t, e.EncryptSecretKeys(passphrase))
	assert.Empty(t, e.SMTP.BounceMailboxOAuth2ClientSecret, "plaintext must not be stored")
	assert.Empty(t, e.SMTP.BounceMailboxOAuth2RefreshToken, "plaintext must not be stored")
	assert.NotEmpty(t, e.SMTP.EncryptedBounceMailboxOAuth2ClientSecret)
	assert.NotEmpty(t, e.SMTP.EncryptedBounceMailboxOAuth2RefreshToken)

	require.NoError(t, e.DecryptSecretKeys(passphrase))
	assert.Equal(t, "client-secret", e.SMTP.BounceMailboxOAuth2ClientSecret)
	assert.Equal(t, "refresh-token", e.SMTP.BounceMailboxOAuth2RefreshToken)
}

// The round trip the console's bounce settings rely on (SMTPBouncePanel.tsx): saved, loaded,
// served redacted, then edited with the password left blank. No response may carry the
// password, and no request may bring a ciphertext of its own.
func TestSMTPBounceMailbox_RoundTripThroughRedactedEdit(t *testing.T) {
	passphrase := "test-passphrase"
	const password = "imap-password-1234"

	persist := func(t *testing.T, integration domain.Integration) domain.Integration {
		t.Helper()
		require.NoError(t, integration.Validate(passphrase))
		require.NoError(t, integration.BeforeSave(passphrase))
		stored, err := json.Marshal(integration)
		require.NoError(t, err)
		assert.NotContains(t, string(stored), password, "the plaintext must not be stored")
		var loaded domain.Integration
		require.NoError(t, json.Unmarshal(stored, &loaded))
		require.NoError(t, loaded.AfterLoad(passphrase))
		return loaded
	}
	fromRequest := func(t *testing.T, body string) domain.Integration {
		t.Helper()
		var req domain.UpdateIntegrationRequest
		require.NoError(t, json.Unmarshal([]byte(body), &req))
		require.NoError(t, req.Validate(passphrase))
		return domain.Integration{ID: "int_smtp", Name: req.Name, Type: domain.IntegrationTypeEmail, EmailProvider: req.Provider}
	}
	const sender = `"senders":[{"id":"s1","email":"news@acme.com","name":"Acme","is_default":true}],"rate_limit_per_minute":25`

	// Created with the password typed in.
	created := fromRequest(t, `{"workspace_id":"ws1","integration_id":"int_smtp","name":"Relay","provider":{"kind":"smtp",`+sender+
		`,"smtp":{"host":"smtp.acme.com","port":587,"use_tls":true,"auth_type":"basic",`+
		`"bounce_mailbox_host":"imap.acme.com","bounce_mailbox_tls":true,"bounce_mailbox_auth_type":"basic",`+
		`"bounce_mailbox_username":"bounce@acme.com","bounce_mailbox_password":"`+password+`"}}}`)
	loaded := persist(t, created)
	require.Equal(t, password, loaded.EmailProvider.SMTP.BounceMailboxPassword)

	// Served to the console: no plaintext, the ciphertext and a hint.
	served := loaded
	smtpCopy := *loaded.EmailProvider.SMTP
	served.EmailProvider.SMTP = &smtpCopy
	served.Redact()
	response, err := json.Marshal(served)
	require.NoError(t, err)
	assert.NotContains(t, string(response), password)
	assert.Equal(t, "1234", served.CredentialHints["smtp.bounce_mailbox_password"])
	ciphertext := served.EmailProvider.SMTP.EncryptedBounceMailboxPassword
	require.NotEmpty(t, ciphertext)

	// Edited from the console: the password left blank. Request validation lets the blank
	// through for UpdateIntegration to fill from the stored integration, and drops a ciphertext
	// sent along with it: the server cannot tell it from another workspace's. The edit runs end to
	// end, through the service, in service/bounce_mailbox_secrets_test.go.
	edited := fromRequest(t, `{"workspace_id":"ws1","integration_id":"int_smtp","name":"Relay","provider":{"kind":"smtp",`+sender+
		`,"smtp":{"host":"smtp.acme.com","port":587,"use_tls":true,"auth_type":"basic",`+
		`"bounce_mailbox_host":"imap.acme.com","bounce_mailbox_tls":true,"bounce_mailbox_auth_type":"basic",`+
		`"bounce_mailbox_username":"bounce@acme.com","bounce_mailbox_folder":"Bounces",`+
		`"encrypted_bounce_mailbox_password":"`+ciphertext+`"}}}`)
	assert.Empty(t, edited.EmailProvider.SMTP.EncryptedBounceMailboxPassword, "a client's ciphertext is never kept")
	assert.Equal(t, "Bounces", edited.EmailProvider.SMTP.BounceMailboxFolder)

	// The allowance ends with the request validation: as it stands, without the stored
	// ciphertext the service puts back, the edit has no password and is not saved.
	err = edited.Validate(passphrase)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "bounce mailbox password is required")
}
