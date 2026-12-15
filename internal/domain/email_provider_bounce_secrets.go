package domain

// Fork feature (mirrored-projects/Notifuse): who may put a bounce mailbox credential on a
// provider.
//
// The IMAP bounce mailbox of an SMTP integration (SMTPSettings.BounceMailbox*) signs in with a
// username and a password, or a username with an OAuth2 client secret and refresh token. All
// four are stored encrypted, and workspaces are served with those ciphertexts
// (Workspace.Redact keeps the encrypted_* forms, for every member). One passphrase encrypts the
// secrets of every workspace on the instance, so a ciphertext a client sends proves nothing: it
// may be another workspace's, copied out of workspaces.get. Kept, it would be decrypted on the
// next load, into
//   - the username, which workspaces.get serves in clear: a decryption oracle for any secret on
//     the instance, another workspace's bounce password included;
//   - or a secret, which the bounce poller signs in with at whatever host this mailbox names.
//
// So every bounce mailbox ciphertext on a provider is the server's own:
//   - every path that takes a provider from a request drops the ciphertexts a client sent, the
//     username's included and whether or not the mailbox is on: the request validators below,
//     WorkspaceService.CreateIntegration, UpdateIntegration and email.testProvider
//     (service/bounce_mailbox_secrets.go);
//   - the username is not a secret: its ciphertext is made from the plaintext username, by
//     ValidateBounceMailbox and EncryptSecretKeys;
//   - a secret's ciphertext is made from a typed plaintext, or, on an update that leaves the
//     secret blank, copied from the stored integration by UpdateIntegration, for the same
//     mailbox host and account only: host and username, and for OAuth2 also the provider,
//     tenant and client ID (service/bounce_mailbox_secrets.go);
//   - a mailbox switched off (no host) keeps no credentials at all: they are dropped on the
//     request paths, before every save and on every load, so none is stored, decrypted or
//     served for it, including one an earlier version stored.
//
// ValidateBounceMailbox may then accept a ciphertext in place of a blank secret: by the time
// it sees one, the service layer has made sure it is this mailbox's stored secret.

// ClearBounceMailboxCiphertexts drops every encrypted bounce mailbox credential, the
// username's included. The plaintexts stay: validation and EncryptSecretKeys encrypt them.
// Safe on a nil receiver.
func (s *SMTPSettings) ClearBounceMailboxCiphertexts() {
	if s == nil {
		return
	}
	s.EncryptedBounceMailboxUsername = ""
	s.EncryptedBounceMailboxPassword = ""
	s.EncryptedBounceMailboxOAuth2ClientSecret = ""
	s.EncryptedBounceMailboxOAuth2RefreshToken = ""
}

// ClearBounceMailboxCredentials drops every bounce mailbox credential, plaintext and
// encrypted. Safe on a nil receiver.
func (s *SMTPSettings) ClearBounceMailboxCredentials() {
	if s == nil {
		return
	}
	s.ClearBounceMailboxCiphertexts()
	s.BounceMailboxUsername = ""
	s.BounceMailboxPassword = ""
	s.BounceMailboxOAuth2ClientSecret = ""
	s.BounceMailboxOAuth2RefreshToken = ""
}

// DropClientBounceMailboxCredentials is applied first on every path that takes a provider
// from a request: the bounce mailbox ciphertexts the client sent are dropped, and with a
// mailbox switched off, the plaintexts too. Safe on a nil receiver.
func (s *SMTPSettings) DropClientBounceMailboxCredentials() {
	if s == nil {
		return
	}
	if !s.HasBounceMailbox() {
		s.ClearBounceMailboxCredentials()
		return
	}
	s.ClearBounceMailboxCiphertexts()
}

// encryptBounceMailboxCredentials is the bounce mailbox part of EmailProvider.EncryptSecretKeys:
// it encrypts the plaintexts present, and clears them. A mailbox switched off is saved with no
// credentials.
func (s *SMTPSettings) encryptBounceMailboxCredentials(passphrase string) error {
	if !s.HasBounceMailbox() {
		s.ClearBounceMailboxCredentials()
		return nil
	}
	if s.BounceMailboxUsername != "" {
		if err := s.EncryptBounceMailboxUsername(passphrase); err != nil {
			return err
		}
		s.BounceMailboxUsername = ""
	}
	if s.BounceMailboxPassword != "" {
		if err := s.EncryptBounceMailboxPassword(passphrase); err != nil {
			return err
		}
		s.BounceMailboxPassword = ""
	}
	// The bounce mailbox OAuth2 secrets were encrypted by ValidateBounceMailbox but their
	// plaintext was never cleared, so it reached the stored JSON.
	if s.BounceMailboxOAuth2ClientSecret != "" {
		if err := s.EncryptBounceMailboxOAuth2ClientSecret(passphrase); err != nil {
			return err
		}
		s.BounceMailboxOAuth2ClientSecret = ""
	}
	if s.BounceMailboxOAuth2RefreshToken != "" {
		if err := s.EncryptBounceMailboxOAuth2RefreshToken(passphrase); err != nil {
			return err
		}
		s.BounceMailboxOAuth2RefreshToken = ""
	}
	return nil
}

// decryptBounceMailboxCredentials is the bounce mailbox part of EmailProvider.DecryptSecretKeys.
// A mailbox switched off has nothing to decrypt: whatever is stored in its credential slots
// (a client's ciphertext, saved before this rule) is dropped unopened.
func (s *SMTPSettings) decryptBounceMailboxCredentials(passphrase string) error {
	if !s.HasBounceMailbox() {
		s.ClearBounceMailboxCredentials()
		return nil
	}
	if s.EncryptedBounceMailboxUsername != "" {
		if err := s.DecryptBounceMailboxUsername(passphrase); err != nil {
			return err
		}
	}
	if s.EncryptedBounceMailboxPassword != "" {
		if err := s.DecryptBounceMailboxPassword(passphrase); err != nil {
			return err
		}
	}
	if s.EncryptedBounceMailboxOAuth2ClientSecret != "" {
		if err := s.DecryptBounceMailboxOAuth2ClientSecret(passphrase); err != nil {
			return err
		}
	}
	if s.EncryptedBounceMailboxOAuth2RefreshToken != "" {
		if err := s.DecryptBounceMailboxOAuth2RefreshToken(passphrase); err != nil {
			return err
		}
	}
	return nil
}

// bounceSecretMissing reports a bounce mailbox secret with neither a plaintext nor a stored
// ciphertext, unless ValidateForUpdate leaves it to the service to fill.
func (s *SMTPSettings) bounceSecretMissing(plaintext, ciphertext string) bool {
	return plaintext == "" && ciphertext == "" && !s.bounceSecretsFromStore
}

// ValidateForCreate validates the provider of a new integration. A new mailbox has no stored
// secret to keep, so its secrets must come in plaintext: the credentials the client may not
// send are dropped first.
func (e *EmailProvider) ValidateForCreate(passphrase string) error {
	e.SMTP.DropClientBounceMailboxCredentials()
	return e.Validate(passphrase)
}

// ValidateForUpdate validates the provider of an integration update. The credentials the
// client may not send are dropped, and a bounce mailbox secret left blank is not required
// here: UpdateIntegration fills it from the stored integration, refuses it when the mailbox
// host or account changed, and validates the result again without this allowance.
func (e *EmailProvider) ValidateForUpdate(passphrase string) error {
	smtp := e.SMTP
	if smtp == nil {
		return e.Validate(passphrase)
	}
	smtp.DropClientBounceMailboxCredentials()
	smtp.bounceSecretsFromStore = true
	defer func() { smtp.bounceSecretsFromStore = false }()
	return e.Validate(passphrase)
}
