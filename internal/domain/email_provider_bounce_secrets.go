package domain

// Fork feature (mirrored-projects/Notifuse): who may put a bounce mailbox secret on a provider.
//
// The IMAP bounce mailbox of an SMTP integration (SMTPSettings.BounceMailbox*) signs in with a
// password, or with an OAuth2 client secret and refresh token. Workspaces are served with the
// ciphertext of those secrets (Workspace.Redact keeps the encrypted_* forms, for every member),
// and one passphrase encrypts the secrets of every workspace on the instance. A ciphertext a
// client sends therefore proves nothing: it may be another workspace's, copied out of
// workspaces.get, and the bounce poller would decrypt it and sign in with it at whatever host
// this mailbox points to.
//
// So only the server puts a bounce mailbox ciphertext on a provider:
//   - the request validation below drops the ciphertexts a client sent;
//   - WorkspaceService.CreateIntegration clears them again, and UpdateIntegration replaces them
//     with the stored ones, for the same mailbox host and account only
//     (service/bounce_mailbox_secrets.go);
//   - email.testProvider drops them.
//
// ValidateBounceMailbox may then accept a ciphertext in place of a blank secret: by the time
// it sees one, the service layer has made sure it is this mailbox's stored secret.

// ClearBounceMailboxCiphertexts drops the encrypted bounce mailbox secrets. The plaintexts
// stay: validation encrypts them. Safe on a nil receiver.
func (s *SMTPSettings) ClearBounceMailboxCiphertexts() {
	if s == nil {
		return
	}
	s.EncryptedBounceMailboxPassword = ""
	s.EncryptedBounceMailboxOAuth2ClientSecret = ""
	s.EncryptedBounceMailboxOAuth2RefreshToken = ""
}

// bounceSecretMissing reports a bounce mailbox secret with neither a plaintext nor a stored
// ciphertext, unless ValidateForUpdate leaves it to the service to fill.
func (s *SMTPSettings) bounceSecretMissing(plaintext, ciphertext string) bool {
	return plaintext == "" && ciphertext == "" && !s.bounceSecretsFromStore
}

// ValidateForCreate validates the provider of a new integration. A new mailbox has no stored
// secret to keep, so its secrets must come in plaintext: ciphertexts the client sent are
// dropped first.
func (e *EmailProvider) ValidateForCreate(passphrase string) error {
	e.SMTP.ClearBounceMailboxCiphertexts()
	return e.Validate(passphrase)
}

// ValidateForUpdate validates the provider of an integration update. Ciphertexts the client
// sent are dropped, and a bounce mailbox secret left blank is not required here:
// UpdateIntegration fills it from the stored integration, refuses it when the mailbox host or
// account changed, and validates the result again without this allowance.
func (e *EmailProvider) ValidateForUpdate(passphrase string) error {
	smtp := e.SMTP
	if smtp == nil {
		return e.Validate(passphrase)
	}
	smtp.ClearBounceMailboxCiphertexts()
	smtp.bounceSecretsFromStore = true
	defer func() { smtp.bounceSecretsFromStore = false }()
	return e.Validate(passphrase)
}
