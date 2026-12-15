package service

import (
	"fmt"

	"github.com/Notifuse/notifuse/internal/domain"
)

// Fork feature (mirrored-projects/Notifuse): the IMAP bounce mailbox credentials of an SMTP
// integration on the paths that write or use an integration from a request. Kept in its own
// file so the upstream functions only gain the line that calls it.
//
// No bounce mailbox ciphertext from a client is kept, decrypted or used, the username's
// included: workspaces serve those ciphertexts to every member and one passphrase encrypts every
// workspace's secrets, so it may be another workspace's, and a username ciphertext kept would
// come back decrypted in workspaces.get (domain/email_provider_bounce_secrets.go). Upstream's
// preserveEmailProviderSecrets lets a caller's ciphertext win for the other credentials; the
// bounce credentials deliberately do not follow it.

// dropClientBounceMailboxCredentials drops the bounce mailbox ciphertexts of a provider built
// from a request, and every bounce credential of a mailbox switched off: on a new integration,
// whose secrets must come in plaintext, and on a provider sent to email.testProvider. That test
// sends through SMTP and never opens the mailbox, so nothing fills the bounce secrets there; a
// mailbox test would have to keep a stored secret for the same mailbox target only, as
// resolveBounceMailboxSecrets does.
func dropClientBounceMailboxCredentials(provider *domain.EmailProvider) {
	if provider != nil {
		provider.SMTP.DropClientBounceMailboxCredentials()
	}
}

// resolveBounceMailboxSecrets sets the bounce mailbox ciphertexts of an integration being
// updated, whatever the client sent in them:
//   - a secret typed in replaces the stored one: its ciphertext is cleared and
//     Integration.Validate encrypts the plaintext;
//   - a secret left blank keeps the stored one, as long as the mailbox target is the one it was
//     stored for. When it changed, the update is refused, so a stored secret is never sent
//     anywhere it was not entered for; with none stored, it is refused as missing;
//   - a secret the mailbox does not sign in with (the password of an OAuth2 mailbox, the refresh
//     token of a Microsoft one) is dropped;
//   - the username's ciphertext is dropped too: Integration.Validate and BeforeSave make it
//     again from the plaintext username, the only form a client may send it in;
//   - a mailbox switched off keeps no credentials at all, the username included.
//
// The target is the host, port, TLS and username; for OAuth2 also the provider, tenant and
// client ID the secret belongs to. The port and TLS count as much as the host: with TLS off,
// the IMAP client signs in over a plain connection (imap_client.go), so the secret crosses the
// network in clear, and another port may be another service. Both sides are compared as
// ValidateBounceMailbox normalised them (a port of 0 is stored as 993).
func resolveBounceMailboxSecrets(updated, existing *domain.Integration) error {
	if updated == nil || updated.EmailProvider.SMTP == nil {
		return nil
	}
	in := updated.EmailProvider.SMTP
	// Again here, for callers that skip request validation: every secret's ciphertext is set
	// below, but the username's would otherwise be the client's.
	in.DropClientBounceMailboxCredentials()
	stored := &domain.SMTPSettings{} // no stored SMTP block: nothing to keep
	if existing != nil && existing.EmailProvider.SMTP != nil {
		stored = existing.EmailProvider.SMTP
	}

	oauth2 := in.BounceMailboxAuthType == "oauth2"
	sameTarget := in.BounceMailboxHost == stored.BounceMailboxHost &&
		in.BounceMailboxPort == stored.BounceMailboxPort &&
		in.BounceMailboxTLS == stored.BounceMailboxTLS &&
		in.BounceMailboxUsername == stored.BounceMailboxUsername
	sameOAuth2App := sameTarget &&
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
			stored.EncryptedBounceMailboxPassword, !oauth2, sameTarget},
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
				"enter the bounce mailbox %s again: the mailbox host, port, TLS or account changed", secret.name))
		default:
			*secret.ciphertext = secret.stored
		}
	}
	return nil
}
