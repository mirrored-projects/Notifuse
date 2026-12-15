package service

import (
	"fmt"

	"github.com/Notifuse/notifuse/internal/domain"
)

// Fork feature (mirrored-projects/Notifuse): the IMAP bounce mailbox secrets of an SMTP
// integration on the paths that write or use an integration from a request. Kept in its own
// file so the upstream functions only gain the line that calls it.
//
// A bounce mailbox ciphertext from a client is never kept, decrypted or used: workspaces serve
// those ciphertexts to every member and one passphrase encrypts every workspace's secrets, so it
// may be another workspace's (domain/email_provider_bounce_secrets.go). Upstream's
// preserveEmailProviderSecrets lets a caller's ciphertext win for the other credentials; the
// bounce secrets deliberately do not follow it.

// clearClientBounceMailboxCiphertexts drops the bounce mailbox ciphertexts of a provider built
// from a request: a new integration, whose secrets must come in plaintext, and a provider
// sent to email.testProvider. That test sends through SMTP and never opens the mailbox, so
// nothing fills the bounce secrets there; a mailbox test would have to keep a stored secret
// for the same host and account only, as resolveBounceMailboxSecrets does.
func clearClientBounceMailboxCiphertexts(provider *domain.EmailProvider) {
	if provider != nil {
		provider.SMTP.ClearBounceMailboxCiphertexts()
	}
}

// resolveBounceMailboxSecrets sets the bounce mailbox ciphertexts of an integration being
// updated, whatever the client sent in them:
//   - a secret typed in replaces the stored one: its ciphertext is cleared and
//     Integration.Validate encrypts the plaintext;
//   - a secret left blank keeps the stored one, as long as the mailbox host and account are the
//     ones it was stored for. When they changed, the update is refused, so a stored secret is
//     never sent to a host it was not entered for; with none stored, it is refused as missing;
//   - a secret the mailbox does not sign in with (the password of an OAuth2 mailbox, the refresh
//     token of a Microsoft one, every secret of a mailbox switched off) is dropped.
//
// The account is the host and the username; for OAuth2 also the provider, tenant and client ID
// the secret belongs to.
func resolveBounceMailboxSecrets(updated, existing *domain.Integration) error {
	if updated == nil || updated.EmailProvider.SMTP == nil {
		return nil
	}
	in := updated.EmailProvider.SMTP
	stored := &domain.SMTPSettings{} // no stored SMTP block: nothing to keep
	if existing != nil && existing.EmailProvider.SMTP != nil {
		stored = existing.EmailProvider.SMTP
	}

	oauth2 := in.BounceMailboxAuthType == "oauth2"
	sameAccount := in.BounceMailboxHost == stored.BounceMailboxHost &&
		in.BounceMailboxUsername == stored.BounceMailboxUsername
	sameOAuth2App := sameAccount &&
		in.BounceMailboxOAuth2Provider == stored.BounceMailboxOAuth2Provider &&
		in.BounceMailboxOAuth2TenantID == stored.BounceMailboxOAuth2TenantID &&
		in.BounceMailboxOAuth2ClientID == stored.BounceMailboxOAuth2ClientID

	secrets := []struct {
		name       string
		plaintext  string
		ciphertext *string
		stored     string
		inUse      bool
		sameTarget bool
	}{
		{"password", in.BounceMailboxPassword, &in.EncryptedBounceMailboxPassword,
			stored.EncryptedBounceMailboxPassword, !oauth2, sameAccount},
		{"OAuth2 client secret", in.BounceMailboxOAuth2ClientSecret, &in.EncryptedBounceMailboxOAuth2ClientSecret,
			stored.EncryptedBounceMailboxOAuth2ClientSecret, oauth2, sameOAuth2App},
		{"OAuth2 refresh token", in.BounceMailboxOAuth2RefreshToken, &in.EncryptedBounceMailboxOAuth2RefreshToken,
			stored.EncryptedBounceMailboxOAuth2RefreshToken, oauth2 && in.BounceMailboxOAuth2Provider == "google", sameOAuth2App},
	}

	// Request validation (EmailProvider.ValidateForUpdate) checked everything else and left a
	// blank secret to this function, so a missing one is refused here, as a validation error.
	for _, secret := range secrets {
		switch {
		case secret.plaintext != "" || !in.HasBounceMailbox() || !secret.inUse:
			// Typed in (Integration.Validate encrypts it), or not used.
			*secret.ciphertext = ""
		case secret.stored == "":
			return domain.NewValidationError(fmt.Sprintf("bounce mailbox %s is required", secret.name))
		case !secret.sameTarget:
			return domain.NewValidationError(fmt.Sprintf(
				"enter the bounce mailbox %s again: the mailbox host or account changed", secret.name))
		default:
			*secret.ciphertext = secret.stored
		}
	}
	return nil
}
