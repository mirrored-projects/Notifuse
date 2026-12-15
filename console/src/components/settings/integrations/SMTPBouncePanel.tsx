import type { ReactNode } from 'react'
import { Form, Input, InputNumber, Radio, Segmented, Switch, type FormRule } from 'antd'
import { useLingui } from '@lingui/react/macro'
import { useBrandName } from '../../../hooks/useBrandName'
import { Panel } from '../../layout'
import { SettingsRow, SettingsRows } from '../SettingsRow'
import type { EmailIntegration } from './EmailProviderCard'
import { labelInSentence } from './emailProviderForm'
import { OptionalLabel, RequiredLabel } from './FieldLabel'
import { useSecretPlaceholder } from './secrets'

// Fork feature (mirrored-projects/Notifuse): bounce processing for SMTP integrations. Kept in its
// own file, beside SMTPDkimPanel, so EmailProviderDrawer only gains the line that renders it and
// upstream merges stay clean. The backend is SMTPSettings.Bounce* (email_provider_smtp.go) and the
// poller in internal/service/smtp_bounce_poller.go.

// The secrets of the bounce mailbox are never sent back, not even their ciphertext: antd submits
// only the fields a Form.Item registers, and none holds one. A secret left blank on an edit keeps
// the stored one, which the server puts back itself, and only for the mailbox target it was
// entered for: host, port, TLS and username (internal/service/bounce_mailbox_secrets.go). When
// one of those changes, the secret must be entered again: its field turns required here, and the
// server refuses the save otherwise. TLS counts: switched off, the password crosses the network
// in clear.

export interface SMTPBouncePanelProps {
  /** The integration being edited; none while adding one. */
  integration?: EmailIntegration
  isOwner: boolean
}

/**
 * The bounce settings of an SMTP integration: the envelope sender bounces return to, and the IMAP
 * mailbox read for bounces and spam complaints. Rendered inside the drawer's form.
 */
export function SMTPBouncePanel({ integration, isOwner }: SMTPBouncePanelProps) {
  const { t, i18n } = useLingui()
  const brand = useBrandName()
  const secretPlaceholder = useSecretPlaceholder(integration)
  const stored = integration?.email_provider?.smtp
  const editing = Boolean(integration)

  // A mailbox is read when it has a host (SMTPSettings.HasBounceMailbox): the rest of its settings
  // are asked for, and sent, only then.
  const host = Form.useWatch(['smtp', 'bounce_mailbox_host'])
  const port = Form.useWatch(['smtp', 'bounce_mailbox_port'])
  const tls = Form.useWatch(['smtp', 'bounce_mailbox_tls'])
  const authType = Form.useWatch(['smtp', 'bounce_mailbox_auth_type']) || 'basic'
  const oauth2Provider = Form.useWatch(['smtp', 'bounce_mailbox_oauth2_provider'])
  const username = Form.useWatch(['smtp', 'bounce_mailbox_username'])
  const tenantId = Form.useWatch(['smtp', 'bounce_mailbox_oauth2_tenant_id'])
  const clientId = Form.useWatch(['smtp', 'bounce_mailbox_oauth2_client_id'])
  const hasMailbox = typeof host === 'string' && host.trim() !== ''

  // The mailbox target a stored secret was entered for, as the server compares it: the host,
  // port, TLS and username, and for OAuth2 also the provider, tenant and client ID. A port is
  // compared as the server stores it: 993 when none is given.
  const differs = (value: unknown, storedValue?: string) => (value ?? '') !== (storedValue ?? '')
  const portOf = (value: unknown) => {
    const number = Number(value)
    return Number.isInteger(number) && number > 0 && number <= 65535 ? number : 993
  }
  const accountChanged =
    differs(host, stored?.bounce_mailbox_host) ||
    portOf(port) !== portOf(stored?.bounce_mailbox_port) ||
    Boolean(tls) !== Boolean(stored?.bounce_mailbox_tls) ||
    differs(username, stored?.bounce_mailbox_username)
  const oauth2AppChanged =
    accountChanged ||
    differs(oauth2Provider, stored?.bounce_mailbox_oauth2_provider) ||
    differs(tenantId, stored?.bounce_mailbox_oauth2_tenant_id) ||
    differs(clientId, stored?.bounce_mailbox_oauth2_client_id)

  const name = (field: string) => ['smtp', field]
  const id = (field: string) => `smtp_${field}`
  const required: FormRule[] = [{ required: true }]
  const isRequired = (rules?: FormRule[]) =>
    Boolean(rules?.some((rule) => typeof rule === 'object' && 'required' in rule && rule.required))
  const labelFor = (label: string, rules?: FormRule[]) =>
    isRequired(rules) ? <RequiredLabel>{label}</RequiredLabel> : <OptionalLabel>{label}</OptionalLabel>

  const textField = (
    field: string,
    label: string,
    options: { help?: ReactNode; placeholder?: string; rules?: FormRule[] } = {}
  ) => (
    <SettingsRow label={labelFor(label, options.rules)} help={options.help} htmlFor={id(field)}>
      <Form.Item
        name={name(field)}
        rules={options.rules}
        messageVariables={{ label: labelInSentence(label, i18n.locale) }}
      >
        <Input placeholder={options.placeholder} disabled={!isOwner} />
      </Form.Item>
    </SettingsRow>
  )

  // `stored` is whether a secret is stored (its ciphertext is served, and only read as a flag);
  // `changed` whether the mailbox it was entered for changed since.
  const secretField = (
    field: string,
    label: string,
    options: { help?: ReactNode; stored: boolean; changed: boolean; fallback: string }
  ) => {
    const keeps = editing && options.stored && !options.changed
    // Unmarked when kept, as upstream's secretField: neither required nor optional to keep it.
    return (
      <SettingsRow label={keeps ? label : <RequiredLabel>{label}</RequiredLabel>} help={options.help} htmlFor={id(field)}>
        <Form.Item
          name={name(field)}
          rules={[{ required: !keeps }]}
          extra={
            keeps
              ? t`Blank keeps the current one.`
              : editing && options.stored
                ? t`Enter it again: the mailbox host, port, TLS or account changed.`
                : undefined
          }
          messageVariables={{ label: labelInSentence(label, i18n.locale) }}
        >
          <Input.Password
            placeholder={keeps ? secretPlaceholder(`smtp.${field}`, true, options.fallback) : options.fallback}
            disabled={!isOwner}
            autoComplete="new-password"
          />
        </Form.Item>
      </SettingsRow>
    )
  }

  const renderOAuth2 = () => (
    <>
      <SettingsRow label={<RequiredLabel>{t`IMAP OAuth2 provider`}</RequiredLabel>}>
        <Form.Item
          name={name('bounce_mailbox_oauth2_provider')}
          rules={[{ required: true, message: t`Please select an OAuth2 provider` }]}
        >
          <Radio.Group
            aria-label={t`IMAP OAuth2 provider`}
            optionType="button"
            disabled={!isOwner}
            options={[
              { value: 'microsoft', label: t`Microsoft 365 / Office 365` },
              { value: 'google', label: t`Google Workspace / Gmail` }
            ]}
          />
        </Form.Item>
      </SettingsRow>
      {textField('bounce_mailbox_username', t`Mailbox email address`, {
        help: t`The bounce mailbox's address, which signs in with OAuth2`,
        placeholder: 'bounce@yourdomain.com',
        rules: [{ required: true, message: t`Email address is required for OAuth2` }]
      })}
      {oauth2Provider === 'microsoft'
        ? textField('bounce_mailbox_oauth2_tenant_id', t`IMAP tenant ID`, {
            help: t`Find this in Azure Portal > Azure Active Directory > Overview`,
            placeholder: '00000000-0000-0000-0000-000000000000',
            rules: [{ required: true, message: t`Tenant ID is required for Microsoft` }]
          })
        : null}
      {oauth2Provider
        ? textField('bounce_mailbox_oauth2_client_id', t`IMAP client ID`, {
            help:
              oauth2Provider === 'microsoft'
                ? t`Find this in Azure Portal > App registrations > Your App > Overview`
                : t`Find this in Google Cloud Console > APIs & Services > Credentials`,
            placeholder: t`Application (Client) ID`,
            rules: [{ required: true, message: t`Client ID is required` }]
          })
        : null}
      {oauth2Provider
        ? secretField('bounce_mailbox_oauth2_client_secret', t`IMAP client secret`, {
            help:
              oauth2Provider === 'microsoft'
                ? t`Create this in Azure Portal > App registrations > Your App > Certificates & secrets`
                : t`Find this in Google Cloud Console > APIs & Services > Credentials`,
            stored: Boolean(stored?.encrypted_bounce_mailbox_oauth2_client_secret),
            changed: oauth2AppChanged,
            fallback: oauth2Provider === 'microsoft' ? t`Client Secret Value` : t`Client Secret`
          })
        : null}
      {oauth2Provider === 'google'
        ? secretField('bounce_mailbox_oauth2_refresh_token', t`IMAP refresh token`, {
            help: t`Obtain this using the OAuth2 playground or your own OAuth flow`,
            stored: Boolean(stored?.encrypted_bounce_mailbox_oauth2_refresh_token),
            changed: oauth2AppChanged,
            fallback: t`Refresh Token`
          })
        : null}
    </>
  )

  const renderBasic = () => (
    <>
      {textField('bounce_mailbox_username', t`Mailbox username`, {
        placeholder: 'bounce@yourdomain.com',
        rules: required
      })}
      {secretField('bounce_mailbox_password', t`Mailbox password`, {
        stored: Boolean(stored?.encrypted_bounce_mailbox_password),
        changed: accountChanged,
        fallback: t`Mailbox password`
      })}
    </>
  )

  return (
    <Panel title={t`Bounce processing`} extra={<span className="text-xs text-ink-3">{t`Optional`}</span>}>
      <SettingsRows>
        <SettingsRow
          label={<OptionalLabel>{t`Bounce address`}</OptionalLabel>}
          help={t`Envelope sender (Return-Path) of outgoing emails, so bounces go to this address instead of the sender's`}
          htmlFor={id('bounce_address')}
        >
          <Form.Item name={name('bounce_address')} rules={[{ type: 'email', message: t`Please enter a valid email` }]}>
            <Input placeholder="bounce@yourdomain.com" disabled={!isOwner} />
          </Form.Item>
        </SettingsRow>
        {textField('bounce_mailbox_host', t`IMAP host`, {
          help: t`The mailbox ${brand} reads bounces and spam complaints from. Leave empty to read none`,
          placeholder: 'imap.yourdomain.com'
        })}
        {hasMailbox ? (
          <>
            <SettingsRow
              label={<OptionalLabel>{t`IMAP port`}</OptionalLabel>}
              help={t`993 for TLS, 143 unencrypted`}
              htmlFor={id('bounce_mailbox_port')}
            >
              <Form.Item name={name('bounce_mailbox_port')}>
                <InputNumber min={1} max={65535} placeholder="993" disabled={!isOwner} />
              </Form.Item>
            </SettingsRow>
            <SettingsRow label={t`IMAP encryption`} htmlFor={id('bounce_mailbox_tls')}>
              <div className="flex items-center gap-2">
                {/* On for a new mailbox. A stored one keeps its value: false is omitted from the
                    JSON, and a default here would switch TLS on at its next save. */}
                <Form.Item
                  name={name('bounce_mailbox_tls')}
                  valuePropName="checked"
                  initialValue={stored?.bounce_mailbox_host ? undefined : true}
                >
                  <Switch disabled={!isOwner} />
                </Form.Item>
                <span className="text-sm text-ink-2">{t`Use TLS`}</span>
              </div>
            </SettingsRow>
            <SettingsRow
              label={<OptionalLabel>{t`Poll interval`}</OptionalLabel>}
              help={t`How often ${brand} reads the mailbox`}
              htmlFor={id('bounce_mailbox_poll_interval_mins')}
            >
              <Form.Item name={name('bounce_mailbox_poll_interval_mins')}>
                <InputNumber min={1} max={60} placeholder="5" suffix={t`min`} disabled={!isOwner} style={{ width: 140 }} />
              </Form.Item>
            </SettingsRow>
            <SettingsRow label={t`IMAP authentication`}>
              <Form.Item name={name('bounce_mailbox_auth_type')} initialValue="basic">
                <Segmented
                  aria-label={t`IMAP authentication`}
                  disabled={!isOwner}
                  options={[
                    { value: 'basic', label: t`Username and password` },
                    { value: 'oauth2', label: 'OAuth2' }
                  ]}
                />
              </Form.Item>
            </SettingsRow>
            {authType === 'oauth2' ? renderOAuth2() : renderBasic()}
            {textField('bounce_mailbox_folder', t`Folder`, {
              help: t`The folder the bounces arrive in. Defaults to INBOX`,
              placeholder: 'INBOX'
            })}
          </>
        ) : null}
      </SettingsRows>
    </Panel>
  )
}
