import type React from 'react'
import { describe, it, expect, vi, beforeEach } from 'vitest'
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { App, ConfigProvider } from 'antd'
import enUS from 'antd/locale/en_US'
import { i18n } from '@lingui/core'
import { I18nProvider } from '@lingui/react'
import { EmailProvidersSettings } from './EmailProvidersSettings'
import { LicenseContext, UNKNOWN_LICENSE } from '../../../contexts/licenseState'
import type { Integration, Workspace } from '../../../services/api/types'
import { api } from '../../../services/api/client'

// Fork feature: the bounce processing of an SMTP integration, seen from the API client as
// IntegrationForms.test.tsx sees every provider form: what the drawer asks for and the body it posts.
vi.mock('../../../services/api/client', () => ({
  api: { get: vi.fn(), post: vi.fn() }
}))
vi.mock('./SMTPDkimPanel', () => ({ SMTPDkimPanel: () => null }))
vi.mock('@tanstack/react-router', () => ({
  Link: ({ children }: { children: React.ReactNode }) => <a href="#">{children}</a>,
  useLocation: ({ select }: { select: (location: { hash: string; state: Record<string, string> }) => unknown }) =>
    select({ hash: '', state: {} })
}))

i18n.loadAndActivate({ locale: 'en', messages: {} })

const sender = { id: 'sender_1', email: 'news@acme.com', name: 'Acme', is_default: true }

const smtpIntegration = (smtp: Record<string, unknown>, hints?: Record<string, string>) =>
  ({
    id: 'int_smtp',
    name: 'Relay',
    type: 'email',
    email_provider: {
      kind: 'smtp',
      senders: [sender],
      rate_limit_per_minute: 50,
      smtp: { host: 'smtp.acme.com', port: 587, use_tls: true, username: 'me@acme.com', auth_type: 'basic', ...smtp }
    },
    ...(hints ? { credential_hints: hints } : {}),
    created_at: '2026-08-01T10:00:00Z',
    updated_at: '2026-08-01T10:00:00Z'
  }) as unknown as Integration

// A mailbox saved by the fork's earlier console: TLS off is omitted from the JSON.
const storedMailbox = {
  bounce_address: 'bounce@acme.com',
  bounce_mailbox_host: 'imap.acme.com',
  bounce_mailbox_port: 143,
  bounce_mailbox_username: 'bounce@acme.com',
  encrypted_bounce_mailbox_username: 'enc-user',
  encrypted_bounce_mailbox_password: 'enc-pw',
  bounce_mailbox_folder: 'Bounces',
  bounce_mailbox_poll_interval_mins: 10,
  bounce_mailbox_auth_type: 'basic'
}

beforeEach(() => {
  vi.clearAllMocks()
  vi.mocked(api.get).mockImplementation((async () => ({})) as typeof api.get)
  vi.mocked(api.post).mockImplementation((async (path: string) =>
    path === '/api/workspaces.createIntegration' ? { integration_id: 'int_new' } : {}) as typeof api.post)
})

const renderPage = (integrations: Integration[] = []) => {
  const workspace = { id: 'ws1', name: 'Acme', settings: {}, integrations } as unknown as Workspace
  return render(
    <I18nProvider i18n={i18n}>
      <ConfigProvider locale={enUS}>
        <App>
          <LicenseContext.Provider value={{ ...UNKNOWN_LICENSE, entitlements: null }}>
            <EmailProvidersSettings workspace={workspace} onSave={vi.fn(async () => {})} isOwner />
          </LicenseContext.Provider>
        </App>
      </ConfigProvider>
    </I18nProvider>
  )
}

const posted = (path: string) =>
  vi
    .mocked(api.post)
    .mock.calls.filter(([p]) => p === path)
    .map(([, body]) => body as { provider: { smtp: Record<string, unknown> } })

const type = (label: string, value: string) => fireEvent.change(screen.getByLabelText(label), { target: { value } })

const save = () =>
  fireEvent.click(within(document.querySelector('[data-drawer-bar]') as HTMLElement).getByRole('button', { name: 'Save' }))

const openNewSMTP = async () => {
  fireEvent.click((await screen.findAllByRole('button', { name: 'Add provider' }))[0])
  const catalogue = await screen.findByRole('dialog', { name: 'Add provider' })
  fireEvent.click(within(catalogue).getByRole('button', { name: /^SMTP/ }))
  await waitFor(() => expect(document.querySelector('[data-drawer-title]')).not.toBeNull())
  type('Host', 'smtp.acme.com')
  type('Port', '587')
  fireEvent.click(screen.getByRole('button', { name: /Add sender/ }))
  const modal = await screen.findByRole('dialog', { name: 'Add sender' })
  fireEvent.change(within(modal).getByLabelText('Email'), { target: { value: 'hello@acme.com' } })
  fireEvent.change(within(modal).getByLabelText('Name'), { target: { value: 'Acme' } })
  fireEvent.click(within(modal).getByRole('button', { name: 'Save' }))
  await waitFor(() => expect(document.querySelector('[data-senders]')).toHaveTextContent('hello@acme.com'))
}

const openEdit = async () => {
  fireEvent.click(screen.getByRole('button', { name: 'More actions' }))
  fireEvent.click(await screen.findByRole('menuitem', { name: 'Edit' }))
  await waitFor(() => expect(document.querySelector('[data-drawer-title]')).not.toBeNull())
}

// The hint under a stored secret once the mailbox target it was entered for changed.
const REENTER = 'Enter it again: the mailbox host, port, TLS or account changed.'

// Each test drives the whole drawer, which takes longer than vitest's 5 s default on a busy runner.
const SLOW = 30_000
// Antd validates asynchronously: on a busy runner its message can take longer than findBy's 1 s.
const LATE = { timeout: 10_000 }

describe('SMTP bounce processing', () => {
  it(
    'asks for the mailbox once it has a host, requires its sign-in, and saves it with TLS on',
    async () => {
      renderPage()
      await openNewSMTP()

      expect(screen.getByRole('heading', { name: 'Bounce processing' })).toBeInTheDocument()
      expect(screen.queryByLabelText('IMAP port')).toBeNull()
      type('Bounce address', 'bounce@acme.com')
      type('IMAP host', 'imap.acme.com')

      expect(await screen.findByLabelText('IMAP port')).toBeInTheDocument()
      expect(screen.getByRole('switch', { name: 'IMAP encryption' })).toBeChecked()
      save()
      expect(await screen.findByText('Please enter mailbox username', {}, LATE)).toBeInTheDocument()
      expect(await screen.findByText('Please enter mailbox password', {}, LATE)).toBeInTheDocument()
      expect(posted('/api/workspaces.createIntegration')).toHaveLength(0)

      type('Mailbox username', 'bounce@acme.com')
      type('Mailbox password', 'imap-pass')
      type('Poll interval', '10')
      type('Folder', 'Bounces')
      save()

      await waitFor(() => expect(posted('/api/workspaces.createIntegration')).toHaveLength(1))
      expect(posted('/api/workspaces.createIntegration')[0].provider.smtp).toEqual({
        host: 'smtp.acme.com',
        port: 587,
        use_tls: true,
        auth_type: 'basic',
        bounce_address: 'bounce@acme.com',
        bounce_mailbox_host: 'imap.acme.com',
        bounce_mailbox_tls: true,
        bounce_mailbox_poll_interval_mins: 10,
        bounce_mailbox_auth_type: 'basic',
        bounce_mailbox_username: 'bounce@acme.com',
        bounce_mailbox_password: 'imap-pass',
        bounce_mailbox_folder: 'Bounces'
      })
    },
    SLOW
  )

  it(
    'refuses a bounce address that is not an email address',
    async () => {
      renderPage()
      await openNewSMTP()
      type('Bounce address', 'not-an-address')
      save()
      expect(await screen.findByText('Please enter a valid email', {}, LATE)).toBeInTheDocument()
      expect(posted('/api/workspaces.createIntegration')).toHaveLength(0)
    },
    SLOW
  )

  it(
    'requires the fields of a Microsoft 365 mailbox signed in with OAuth2',
    async () => {
      renderPage()
      await openNewSMTP()
      type('IMAP host', 'outlook.office365.com')
      const method = await screen.findByRole('radiogroup', { name: 'IMAP authentication' })
      fireEvent.click(within(method).getByText('OAuth2'))
      expect(await screen.findByText('Mailbox email address')).toBeInTheDocument()
      expect(screen.queryByLabelText('Mailbox password')).toBeNull()
      save()
      expect(await screen.findByText('Please select an OAuth2 provider', {}, LATE)).toBeInTheDocument()
      expect(await screen.findByText('Email address is required for OAuth2', {}, LATE)).toBeInTheDocument()

      const provider = screen.getByRole('radiogroup', { name: 'IMAP OAuth2 provider' })
      fireEvent.click(within(provider).getByText('Microsoft 365 / Office 365'))
      expect(await screen.findByLabelText('IMAP tenant ID')).toBeInTheDocument()
      expect(screen.queryByLabelText('IMAP refresh token')).toBeNull()
      type('Mailbox email address', 'bounce@acme.com')
      type('IMAP tenant ID', 'tenant-1')
      type('IMAP client ID', 'client-1')
      save()
      expect(await screen.findByText('Please enter IMAP client secret', {}, LATE)).toBeInTheDocument()

      type('IMAP client secret', 'secret-1')
      save()
      await waitFor(() => expect(posted('/api/workspaces.createIntegration')).toHaveLength(1))
      expect(posted('/api/workspaces.createIntegration')[0].provider.smtp).toMatchObject({
        bounce_mailbox_host: 'outlook.office365.com',
        bounce_mailbox_auth_type: 'oauth2',
        bounce_mailbox_oauth2_provider: 'microsoft',
        bounce_mailbox_username: 'bounce@acme.com',
        bounce_mailbox_oauth2_tenant_id: 'tenant-1',
        bounce_mailbox_oauth2_client_id: 'client-1',
        bounce_mailbox_oauth2_client_secret: 'secret-1'
      })
    },
    SLOW
  )

  it(
    'keeps a stored mailbox on an edit: its password left blank, no ciphertext sent back, TLS still off',
    async () => {
      renderPage([smtpIntegration(storedMailbox, { 'smtp.bounce_mailbox_password': 'pW9x' })])
      await openEdit()

      expect(await screen.findByLabelText('Mailbox password')).toHaveAttribute('placeholder', '••••••••pW9x')
      expect(screen.getByLabelText('IMAP host')).toHaveValue('imap.acme.com')
      expect(screen.getByLabelText('Bounce address')).toHaveValue('bounce@acme.com')
      expect(screen.getByRole('switch', { name: 'IMAP encryption' })).not.toBeChecked()
      expect(screen.getByText('Blank keeps the current one.')).toBeInTheDocument()
      save()

      await waitFor(() => expect(posted('/api/workspaces.updateIntegration')).toHaveLength(1))
      const smtp = posted('/api/workspaces.updateIntegration')[0].provider.smtp
      expect(smtp).toMatchObject({
        bounce_address: 'bounce@acme.com',
        bounce_mailbox_host: 'imap.acme.com',
        bounce_mailbox_port: 143,
        bounce_mailbox_username: 'bounce@acme.com',
        bounce_mailbox_folder: 'Bounces',
        bounce_mailbox_poll_interval_mins: 10,
        bounce_mailbox_auth_type: 'basic'
      })
      // The server keeps the stored password itself: a ciphertext from a client is never used.
      expect(smtp.bounce_mailbox_password).toBeUndefined()
      expect(smtp.encrypted_bounce_mailbox_password).toBeUndefined()
      expect(smtp.bounce_mailbox_tls).toBeUndefined()
    },
    SLOW
  )

  it(
    'stops reading the mailbox when its host is cleared',
    async () => {
      renderPage([smtpIntegration(storedMailbox)])
      await openEdit()
      type('IMAP host', '')
      await waitFor(() => expect(screen.queryByLabelText('Mailbox username')).toBeNull())
      save()

      await waitFor(() => expect(posted('/api/workspaces.updateIntegration')).toHaveLength(1))
      const smtp = posted('/api/workspaces.updateIntegration')[0].provider.smtp
      expect(smtp.bounce_mailbox_host).toBe('')
      expect(smtp.bounce_mailbox_username).toBeUndefined()
      expect(smtp.encrypted_bounce_mailbox_password).toBeUndefined()
    },
    SLOW
  )

  it(
    'asks for the password again when the mailbox host or account changes',
    async () => {
      renderPage([smtpIntegration(storedMailbox, { 'smtp.bounce_mailbox_password': 'pW9x' })])
      await openEdit()
      await screen.findByLabelText('Mailbox password')

      type('Mailbox username', 'other@acme.com')
      expect(await screen.findByText(REENTER)).toBeInTheDocument()
      expect(screen.getByLabelText('Mailbox password')).toHaveAttribute('placeholder', 'Mailbox password')
      type('Mailbox username', 'bounce@acme.com')
      expect(await screen.findByText('Blank keeps the current one.')).toBeInTheDocument()

      type('IMAP host', 'imap.elsewhere.com')
      // The field follows the form's watched values, which settle after the change event.
      expect(await screen.findByText(REENTER)).toBeInTheDocument()
      save()
      expect(await screen.findByText('Please enter mailbox password', {}, LATE)).toBeInTheDocument()
      expect(posted('/api/workspaces.updateIntegration')).toHaveLength(0)

      type('Mailbox password', 'imap-pass-2')
      save()
      await waitFor(() => expect(posted('/api/workspaces.updateIntegration')).toHaveLength(1))
      const smtp = posted('/api/workspaces.updateIntegration')[0].provider.smtp
      expect(smtp).toMatchObject({ bounce_mailbox_host: 'imap.elsewhere.com', bounce_mailbox_password: 'imap-pass-2' })
      expect(smtp.encrypted_bounce_mailbox_password).toBeUndefined()
    },
    SLOW
  )

  it(
    'asks for the password again when the mailbox port or TLS changes',
    async () => {
      const onTLS = { ...storedMailbox, bounce_mailbox_port: 993, bounce_mailbox_tls: true }
      renderPage([smtpIntegration(onTLS, { 'smtp.bounce_mailbox_password': 'pW9x' })])
      await openEdit()
      expect(await screen.findByText('Blank keeps the current one.')).toBeInTheDocument()

      // TLS off: the stored password would cross the network in clear.
      fireEvent.click(screen.getByRole('switch', { name: 'IMAP encryption' }))
      expect(await screen.findByText(REENTER)).toBeInTheDocument()
      expect(screen.getByLabelText('Mailbox password')).toHaveAttribute('placeholder', 'Mailbox password')
      fireEvent.click(screen.getByRole('switch', { name: 'IMAP encryption' }))
      expect(await screen.findByText('Blank keeps the current one.')).toBeInTheDocument()

      type('IMAP port', '995')
      expect(await screen.findByText(REENTER)).toBeInTheDocument()
      save()
      expect(await screen.findByText('Please enter mailbox password', {}, LATE)).toBeInTheDocument()
      expect(posted('/api/workspaces.updateIntegration')).toHaveLength(0)

      type('Mailbox password', 'imap-pass-2')
      save()
      await waitFor(() => expect(posted('/api/workspaces.updateIntegration')).toHaveLength(1))
      expect(posted('/api/workspaces.updateIntegration')[0].provider.smtp).toMatchObject({
        bounce_mailbox_port: 995,
        bounce_mailbox_tls: true,
        bounce_mailbox_password: 'imap-pass-2'
      })
    },
    SLOW
  )

  it(
    'asks for the OAuth2 client secret again when the app it belongs to changes',
    async () => {
      renderPage([
        smtpIntegration({
          bounce_mailbox_host: 'outlook.office365.com',
          bounce_mailbox_auth_type: 'oauth2',
          bounce_mailbox_username: 'bounce@acme.com',
          bounce_mailbox_oauth2_provider: 'microsoft',
          bounce_mailbox_oauth2_tenant_id: 'tenant-1',
          bounce_mailbox_oauth2_client_id: 'client-1',
          encrypted_bounce_mailbox_oauth2_client_secret: 'enc-secret'
        })
      ])
      await openEdit()
      expect(await screen.findByText('Blank keeps the current one.')).toBeInTheDocument()

      type('IMAP client ID', 'client-2')
      expect(await screen.findByText(REENTER)).toBeInTheDocument()
      save()
      expect(await screen.findByText('Please enter IMAP client secret', {}, LATE)).toBeInTheDocument()
      expect(posted('/api/workspaces.updateIntegration')).toHaveLength(0)
    },
    SLOW
  )

  it(
    "shows the server's reason when it refuses the save",
    async () => {
      vi.mocked(api.post).mockImplementation((async (path: string) => {
        if (path === '/api/workspaces.updateIntegration') {
          throw new Error('enter the bounce mailbox password again: the mailbox host, port, TLS or account changed')
        }
        return {}
      }) as typeof api.post)
      renderPage([smtpIntegration(storedMailbox)])
      await openEdit()
      await screen.findByLabelText('Mailbox password')
      save()
      expect(
        await screen.findByText(
          'enter the bounce mailbox password again: the mailbox host, port, TLS or account changed',
          {},
          LATE
        )
      ).toBeInTheDocument()
    },
    SLOW
  )
})
