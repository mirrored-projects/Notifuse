package app

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Fork feature: the SMTP bounce poller signs OAuth2 mailboxes in with a token from their own
// OAuth2 app (service/bounce_mailbox_oauth2.go). The poller's token provider is set after it is
// built, so a missing SetOAuth2Provider call compiles, and then every OAuth2 bounce mailbox
// sends XOAUTH2 with an empty token, as b3602072 did.
func TestAppWiresBounceMailboxOAuth2Tokens(t *testing.T) {
	app := initialisedApp(t, nil)
	require.NotNil(t, app.smtpBouncePoller)

	field := unexportedField(t, app.smtpBouncePoller, "oauth2Provider")
	require.False(t, field.IsNil(), "the bounce poller must be given an OAuth2 token provider")

	provider := readInterface(field)
	assert.Equal(t, "*service.BounceMailboxOAuth2Tokens", fmt.Sprintf("%T", provider))
	assert.False(t, unexportedField(t, provider, "tokens").IsNil(), "the provider fetches with an OAuth2 token service")
}
