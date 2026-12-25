# ShopSleuth identity controls

Admin → Users and sign-in groups all OIDC settings into provider and client credentials, sign-in options, roles and access, and an expandable discovery and recovery section. The user directory is below these groups. Locked values remain visible in disabled fields beside their controlling deployment variable; credential secrets remain write-only.

In Admin → Users and sign-in, a successful app sign-in records a safe profile label (or “App user”), local reference, member/admin role and last sign-in time. Identity provider directory permissions are not required. Accounts that have never signed in are not shown. A recorded role is historical; Authentik still owns group membership and live authorization. Email, provider subject, token and raw group claims are not exposed.

If `OIDC_ALLOWED_GROUPS` is set, it owns the member access setting and the controls are disabled. If it is unset, `OIDC_ALLOWED_MEMBER_GROUPS` supplies the deployment-approved upper bound and default, and Admin can narrow member access within it. This is checked on new sign-ins and does not revoke existing sessions. Administrators must still meet the original deployment requirements, and cannot be promoted through this screen.

The ordinary `OIDC_CLIENT_ID` and `OIDC_CLIENT_SECRET` environment variables are authoritative as a pair, including over previously saved WebUI values. A partial or empty pair is invalid. To opt in to WebUI credential management, omit both ordinary variables, set `OIDC_ALLOW_WEB_CLIENT=1`, and supply a valid deployment-only fallback pair via `OIDC_RECOVERY_CLIENT_ID` and `OIDC_RECOVERY_CLIENT_SECRET`. This pair handles sign-in until a verified WebUI draft is activated and provides recovery if WebUI configuration is lost. Keep it registered with the same pinned issuer and callback. Neither credential secret is displayed. `OIDC_ISSUER`, `APP_URL` and `OIDC_ADMIN_GROUPS` stay deployment-owned.

In WebUI mode, to rotate the existing Authentik client without replacing live sign-in while staging a draft:

1. Keep the existing issuer and callback. Enter a replacement client ID and secret and save a draft. Values are encrypted; the secret is never returned.
2. Use **Verify with provider**. The app uses its existing callback with a separate state and PKCE flow and requires the same administrator account, issuer and subject.
3. Return to ShopSleuth and confirm **Activate verified draft** within ten minutes. The authorizing administrator must activate it. A failure, expired test or discarded draft has no effect on active sign-in.

When changing client IDs, verify that admitted members retain stable subject identifiers at the provider. Otherwise their existing job ownership will not carry across; the trial detects subject changes only for the verifying administrator. If possible, rotate the secret without changing the registered ID. Keep the deployment credentials valid where the provider permits.

For recovery, set `OIDC_USE_DEPLOYMENT_ONLY=1` in the web deployment and restart the web service. This ignores web-admin identity overrides and uses the ordinary environment pair if present, otherwise the recovery pair, and restores deployment group defaults. If the original provider credential was revoked, restore valid deployment credentials too. Changing the pinned configuration requires a fresh proof. No Docker credentials or host access are used by this screen.


## Protocol options and trust boundaries

Under **OpenID Connect → Sign-in options**, scopes and the login prompt may be managed independently of client credentials. `OIDC_SCOPE` (space-separated, mandatory `openid profile`, optional `email` and `groups`) and `OIDC_PROMPT` (empty for the provider default, or `login` to request fresh authentication) own their respective fields whenever present in deployment. Remove a variable and redeploy to make its field editable. Blank `OIDC_SCOPE` is invalid; blank `OIDC_PROMPT` explicitly selects and locks the provider default.

Save a protocol draft, verify through the same pinned issuer as the same administrator, then explicitly activate the verified draft within ten minutes. The draft uses the **currently active client** without copying its deployment credential into the draft. Group claims remain mandatory; the trial fails if the provider does not return the administrator's expected identity and groups. The provider default prompt is exercised through a forced-login trial for fresh proof. A changed client, changed deployment policy or changed protocol configuration invalidates a previous proof. Current sign-ins and accepted groups are unchanged while staging. The recovery override ignores WebUI protocol and client/group changes.

The identity provider's authorization, token, user-information and signing-key endpoints come from discovery at the pinned `OIDC_ISSUER`; the UI deliberately does not accept separate arbitrary endpoints. The app callback is derived from the public `APP_URL`. The issuer, callback, deployment administrator groups, permitted member-group bounds, S256 PKCE, identity validation, recovery credentials and recovery override are deployment/security trust anchors, not runtime fields. Altering them independently could redirect client credentials, change member identity or grant administrator access. Provider logout is not a separate configurable destination: ShopSleuth revokes its own session on sign-out. The editable login button label remains under Admin → Appearance, linked directly from the identity page.
