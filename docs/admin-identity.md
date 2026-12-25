# ShopSleuth identity controls

In Admin → Users and sign-in, a successful app sign-in records a safe profile label (or “App user”), local reference, member/admin role and last sign-in time. Identity provider directory permissions are not required. Accounts that have never signed in are not shown. A recorded role is historical; Authentik still owns group membership and live authorization. Email, provider subject, token and raw group claims are not exposed.

If `OIDC_ALLOWED_GROUPS` is set, it owns the member access setting and the controls are disabled. If it is unset, `OIDC_ALLOWED_MEMBER_GROUPS` supplies the deployment-approved upper bound and default, and Admin can narrow member access within it. This is checked on new sign-ins and does not revoke existing sessions. Administrators must still meet the original deployment requirements, and cannot be promoted through this screen.

The ordinary `OIDC_CLIENT_ID` and `OIDC_CLIENT_SECRET` environment variables are authoritative as a pair, including over previously saved WebUI values. A partial or empty pair is invalid. To opt in to WebUI credential management, omit both ordinary variables, set `OIDC_ALLOW_WEB_CLIENT=1`, and supply a valid deployment-only fallback pair via `OIDC_RECOVERY_CLIENT_ID` and `OIDC_RECOVERY_CLIENT_SECRET`. This pair handles sign-in until a verified WebUI draft is activated and provides recovery if WebUI configuration is lost. Keep it registered with the same pinned issuer and callback. Neither credential secret is displayed. `OIDC_ISSUER`, `APP_URL` and `OIDC_ADMIN_GROUPS` stay deployment-owned.

In WebUI mode, to rotate the existing Authentik client without replacing live sign-in while staging a draft:

1. Keep the existing issuer and callback. Enter a replacement client ID and secret and save a draft. Values are encrypted; the secret is never returned.
2. Use **Verify with Authentik**. The app uses its existing callback with a separate state and PKCE flow and requires the same administrator account, issuer and subject.
3. Return to ShopSleuth and confirm **Activate verified draft** within ten minutes. The authorizing administrator must activate it. A failure, expired test or discarded draft has no effect on active sign-in.

When changing client IDs, verify that admitted members retain stable subject identifiers at the provider. Otherwise their existing job ownership will not carry across; the trial detects subject changes only for the verifying administrator. If possible, rotate the secret without changing the registered ID. Keep the deployment credentials valid where the provider permits.

For recovery, set `OIDC_USE_DEPLOYMENT_ONLY=1` in the web deployment and restart the web service. This ignores web-admin identity overrides and uses the ordinary environment pair if present, otherwise the recovery pair, and restores deployment group defaults. If the original provider credential was revoked, restore valid deployment credentials too. Changing the pinned configuration requires a fresh proof. No Docker credentials or host access are used by this screen.
