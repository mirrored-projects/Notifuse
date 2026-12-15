package service

import (
	"context"
	"errors"
	"fmt"
	"net/url"

	"github.com/Notifuse/notifuse/internal/domain"
)

// Fork feature (mirrored-projects/Notifuse): the OAuth2 access token an IMAP bounce mailbox
// signs in with (SMTPBouncePoller, XOAUTH2). Kept in its own file; app.go only gains the line
// that hands it to the poller.

// BounceMailboxOAuth2Tokens gets the access token of a bounce mailbox from the mailbox's own
// OAuth2 app (SMTPSettings.BounceMailboxOAuth2*), with the token requests of
// OAuth2TokenService, the service the SMTP sender signs in with: a client credentials grant
// for Microsoft, a refresh token grant for Google.
//
// It does not go through that service's token cache: each poll fetches a token with this
// mailbox's own secret, so the token sent to the mailbox's IMAP host is always one its own
// credentials obtained. Polls are minutes apart, so the extra token requests are few.
type BounceMailboxOAuth2Tokens struct {
	tokens *OAuth2TokenService
}

// NewBounceMailboxOAuth2Tokens returns the bounce poller's token provider, fetching with tokens.
func NewBounceMailboxOAuth2Tokens(tokens *OAuth2TokenService) *BounceMailboxOAuth2Tokens {
	return &BounceMailboxOAuth2Tokens{tokens: tokens}
}

// GetIMAPAccessToken fetches an access token for the bounce mailbox of smtp.
func (b *BounceMailboxOAuth2Tokens) GetIMAPAccessToken(ctx context.Context, smtp *domain.SMTPSettings) (string, error) {
	if b == nil || b.tokens == nil {
		return "", errors.New("no OAuth2 token service")
	}
	if smtp == nil {
		return "", errors.New("no bounce mailbox settings")
	}

	// The mailbox's app, in the fields the token requests read. The tenant ID is a path
	// segment of the Microsoft token URL, so it stays one.
	app := &domain.SMTPSettings{
		Username:           smtp.BounceMailboxUsername,
		OAuth2Provider:     smtp.BounceMailboxOAuth2Provider,
		OAuth2TenantID:     url.PathEscape(smtp.BounceMailboxOAuth2TenantID),
		OAuth2ClientID:     smtp.BounceMailboxOAuth2ClientID,
		OAuth2ClientSecret: smtp.BounceMailboxOAuth2ClientSecret,
		OAuth2RefreshToken: smtp.BounceMailboxOAuth2RefreshToken,
	}

	var token string
	var err error
	switch app.OAuth2Provider {
	case "microsoft":
		token, _, err = b.tokens.fetchMicrosoftToken(ctx, app)
	case "google":
		token, _, err = b.tokens.fetchGoogleToken(ctx, app)
	default:
		return "", fmt.Errorf("unsupported bounce mailbox OAuth2 provider: %q", app.OAuth2Provider)
	}
	if err != nil {
		return "", err
	}
	if token == "" {
		return "", errors.New("the OAuth2 token response carried no access token")
	}
	return token, nil
}
