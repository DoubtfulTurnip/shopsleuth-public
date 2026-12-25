# ShopSleuth

**Check before you buy.** ShopSleuth is an NZ-first, self-hosted web application for investigating retailer and product links. It collects the evidence available from a retailer's public page and optional independent sources, explains what could be checked, and shows where information is missing.

It is an evidence assistant, not a trust certification, fraud detector or price guarantee. A working site, a search result or the absence of a threat match is not proof that a retailer is safe. Always check the final price, availability, merchant identity and payment terms independently.

## Features

- **Link checker:** paste a retailer or product URL and follow the investigation as the durable background queue processes it. Reports distinguish retailer-supplied facts, independent references and incomplete checks.
- **Private check context:** optionally record where you found an item (including social media), mark its sensitivity and add your own notes.
- **Profile:** manage personal provider credentials and community statistics participation. Personal keys override the configured global keys for that account's own jobs.
- **Community statistics:** coarse, rounded counts across eligible investigations, with small cohorts suppressed.
- **Provider integrations:** direct HTTP retrieval, optional Firecrawl and Browserless rendering, local SearXNG or Brave Search, Google Web Risk, and optional evidence explanations using OpenRouter or local Ollama.
- **Administration:** grouped settings with explicit configuration ownership, renderer ordering and diagnostics, identity management, app limits and health.
- **Feedback and operational notifications:** submit bugs and feature requests; administrators can manage reports and opt in to Gotify, Apprise and SMTP alerts.
- **Self-hosted deployment:** separate web and worker processes, shared SQLite storage, OIDC sign-in and Docker Compose.

## Quick start

Requirements: Docker Engine with the Compose plugin, a trusted OIDC identity provider (the documented integration is Authentik), a TLS reverse proxy, and the ability to enforce network egress restrictions. The published image is AMD64. Keep the deployment access-restricted while configuring and validating it.

1. Create a dedicated confidential OIDC client. Register exactly `https://shop.example.com/oauth/callback`, changing the example hostname to your application hostname. Configure a permitted `groups` claim in the ID token and separate member and administrator groups.
2. Copy [`.env.example`](.env.example) to an untracked, access-restricted `.env` and configure the following values:

   | Setting | Purpose |
   | --- | --- |
   | `APP_URL` | HTTPS application origin, e.g. `https://shop.example.com` |
   | `OIDC_ISSUER` | HTTPS issuer for the registered identity-provider application |
   | `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` | Confidential client credentials |
   | `OIDC_ALLOWED_GROUPS` | Explicit allowed member groups |
   | `OIDC_ADMIN_GROUPS` | Separate, restricted administrator groups |
   | `SHOPSLEUTH_SESSION_SECRET` | Strong, persistent session secret (at least 32 characters) |
   | `SHOPSLEUTH_SETTINGS_KEY` | Separate persistent Fernet encryption key, shared by web and worker |
   | `BLOCKED_SUFFIXES` | All internal DNS suffixes that must never be queried as retailers |
   | `SHOPSLEUTH_IMAGE` | Approved image reference for both services, preferably a verified digest |

   For example, generate distinct secrets locally using Python (install the requirements first for Fernet). Store the output securely, not in shell transcripts or Git:

   ```sh
   python -c "import secrets; print(secrets.token_urlsafe(48))"
   python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
   ```

3. Authenticate to the registry if required. Verify the image's source and revision, then use its immutable digest in `SHOPSLEUTH_IMAGE`. Pull and start the services:

   ```sh
   docker compose pull
   docker compose up -d --no-build
   ```

4. The included Compose file binds the web port to loopback (default 8815). Configure a TLS reverse proxy to that local HTTP listener. Keep the worker inaccessible from the public network. Enforce outbound restrictions independently of the Compose example: block private, loopback, link-local, metadata, internal and management destinations except explicitly approved service routes. Reverse-proxy isolation and OIDC alone do not provide egress isolation.
5. Verify allowed and denied accounts, administrator access, session expiry, job ownership, storage and worker health, outbound network restrictions and a representative investigation before wider use.

For release images, see [image delivery](docs/image-delivery.md). For development, build from a checkout instead:

```sh
docker compose -f compose.yml -f compose.local.yml build web
docker compose -f compose.yml -f compose.local.yml up -d --no-build
```

## Using ShopSleuth

Sign in and paste a retailer or product link. Optional context includes where you saw it, whether it is sensitive, and up to 600 characters of notes. This context stays attached to the check, is encrypted and owner-scoped, and is not transmitted to search services or AI providers.

In **Profile**, enter or remove a personal credential for a supported provider. Keys are encrypted, write-only and never returned in a report. Personal credentials affect only that owner's jobs; they cannot enable disabled providers, change endpoints or bypass application quotas and cost limits. Removing a key reverts to the configured global default, including a deployment-supplied key. Personal-key investigations bypass the shared evidence cache. Queued jobs resolve credentials when claimed by the worker; a running job retains its existing snapshot.

## Privacy and community statistics

Statistics are visible to signed-in users only. Participation is enabled by default and can be switched off in Profile, which also withdraws retained contributions. Only completed checks explicitly classified as ordinary, non-sensitive shopping are eligible. Unclassified and sensitive checks, URLs with query strings, free-text notes and known sensitive URL terms are excluded.

The dashboard displays only coarse counts across the latest six complete UTC days. It requires at least five contributors, limits each contributor to five checks and rounds counts down to multiples of five. No links, users, product or category breakdowns, source selections, notes, individual timestamps or exact counts are displayed. Classification depends in part on the user's selection and is not a guarantee that all sensitive subject matter can be identified.

Jobs and their private context are retained for seven days. Provider credentials and feedback reports persist separately. The application shares a short-lived cache of eligible evidence, but not private notes or personal credentials. Do not submit confidential URLs or include secrets in notes or feedback. Enabled external providers may receive the information required for their checks; review their terms, retention, privacy and cost policies before enabling them. See [community statistics](docs/community-statistics.md) and [personal profiles](docs/personal-profile.md).

## Administrator guide

Administration requires both permitted member access and a distinct administrator group recognised at OIDC sign-in. Each protected page and API request is checked server-side; a granted admin session lasts 20 minutes. Sign out and back in after group changes or expiry. A revoked administrator can retain the grant until expiry, so revoke their existing application session for emergency removal.

### Configuration ownership

Administration is organised into bookmarkable sections, including appearance, search and AI, retailer fetch tools, fetch diagnostics, deployment controls, users and sign-in, notifications and feedback reports.

A process environment variable takes precedence over WebUI settings whenever it is present, even when blank. Owned fields are disabled in Admin and the API rejects attempts to edit them. Remove the variable entirely and redeploy to return control to the WebUI; previously saved values or safe defaults then apply. Personal credentials are a separate, owner-specific override of global provider defaults. Environment variables still control the administrator's global settings, enabled providers, trust boundaries and applicable limits.

Set a dedicated `SHOPSLEUTH_SETTINGS_KEY` in both services. Admin-entered secrets use encrypted storage, are never returned, and changing a key without migrating the stored records does not decrypt them. Without a usable key, optional encrypted settings are unavailable. Preserve this key and the session secret separately in protected deployment storage and backups.

### Retailer fetch tools and diagnostics

Direct HTTP retrieval always runs first. Optional Firecrawl, self-hosted Browserless and Browserless Cloud can render recognised public HTTPS product pages without query strings, where direct retrieval succeeded but did not identify product details. The optional tier order is configurable in Admin, with deployment-set priorities locked. Disabled or unconfigured renderers are skipped. Refusals, rate limits and verification challenges do not trigger retries through a renderer.

- **Firecrawl and self-hosted Browserless:** supply an exact, approved private IPv4 HTTP origin (no URL credentials, query string or arbitrary path) as a deployment pin or provide an allowlist of exact origins for WebUI selection: `SHOPSLEUTH_FIRECRAWL_ALLOWED_URLS` and `SHOPSLEUTH_BROWSERLESS_ALLOWED_URLS`. Set these consistently on web and worker. Confirm the rendering service's own browser cannot access private, metadata or management addresses, including redirects and subresources, before setting `SHOPSLEUTH_ISOLATED_RENDERERS=1`. Restrict network access to the approved service IPs and ports. Firecrawl must support the v1 scrape API with raw HTML and status/source metadata; Browserless uses its ordinary content API. The WebUI can save a draft URL before deployment approval. Rendering cannot connect until deployment permits the exact origin and required isolation. For a reachability-only check before isolation is verified, deployment may set `SHOPSLEUTH_FIRECRAWL_PROBE_ALLOWED_URLS` or `SHOPSLEUTH_BROWSERLESS_PROBE_ALLOWED_URLS` to exact private origins and grant web-only egress to those ports. This never activates rendering or grants worker access. The connection test accepts the saved or entered URL only if exactly approved by deployment. It uses a bounded GET to Firecrawl readiness (current or legacy path), or the Browserless origin root, without credentials, redirects, response body or retailer requests.
- **Browserless Cloud:** enable only after providing a dedicated token and selecting an approved official region. The default cap is 20 requested renders per UTC calendar month, including failed attempts. This counts application attempts, not billing units or other clients' usage.
- **Fetch diagnostics:** view aggregate tier outcomes over seven days and current Browserless Cloud consumption. Diagnostics do not retain user identifiers, submitted URLs or raw error messages.

### Search and analysis

All optional providers are off until enabled. A configured local SearXNG instance takes precedence over Brave Search; configure a deployment-pinned endpoint or an approved-origin allowlist. Google Web Risk Lookup excludes URLs with query strings. Search snippets and threat results are only partial evidence.

OpenRouter and Ollama are mutually exclusive AI explanation providers. OpenRouter requires a model and input/output prices with an estimated maximum of USD 0.02 per request. Configure separate provider-side spend limits; the application estimate is not a billing guarantee. Ollama must run in a trusted local deployment with an installed model and cloud features disabled; independently verify isolation and set `SHOPSLEUTH_OLLAMA_LOCAL_ONLY=1` with a pinned or approved private endpoint. No alternate paid AI provider is used after a failure. Reports remain usable without AI.

### Users and sign-in

The identity view records successful sign-ins, a safe display label, last-seen role and sign-in time. It is not a full identity-provider directory. Where deployment permits it, member access can be narrowed to approved groups; issuer, callback and administrator trust remain deployment-owned. WebUI client rotation is an opt-in, staged procedure that requires a deployment recovery client and verification through the existing trusted issuer before activation. See [identity setup and recovery](docs/admin-identity.md).

### Feedback and notifications

Users can submit plain-text bugs and feature requests in **Feedback** and view their own reports and resolutions. Administrators can filter reports and update status and resolution. Do not include secrets, personal information or private links. No investigation or page URL is automatically attached. See [feedback](docs/feedback.md).

Configure optional Gotify, stateful Apprise or SMTP channels in **Notifications**. You may stage destinations in the WebUI; they must be approved by deployment before enabling or testing them. SMTP validates TLS certificates and uses implicit TLS on port 465 or mandatory STARTTLS elsewhere. Alerts use fixed messages for failed investigations, no evidence and new feedback; they contain no submitted URLs, reports, user identities or customer content. Tests require explicit confirmation and sending is rate-limited. Channels default off. See [notification configuration](docs/notifications.md) for exact variables and egress requirements.

### Service health and limits

The deployment section reports web and worker versions, database reachability, aggregate queue activity and last worker check-in. A delayed check-in can occur while a job is running. Public `/health` is a minimal liveness check, not a full infrastructure monitor.

Administrators can configure maximum active jobs (1–50), new jobs per owner per hour (1–30), and direct retailer read timeout (2–8 seconds). Existing jobs are not cancelled. The application does not control Docker, the reverse proxy, network rules or infrastructure releases.

## Storage, updates and recovery

The Compose services share a named SQLite data volume. Back up the database using SQLite's online backup API, or stop both services before copying its storage. Protect backups, encryption keys and session secrets. Preserve a verified prior image digest; both services should run the same image. For rollback, restore the previous image and only restore database state if the release's schema migration requires it. Never delete the persistent volume as part of a normal rollback.

ShopSleuth uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html). GitHub Actions checks pull requests without publishing images and publishes verified default-branch images for application changes. Release tags promote the verified image rather than building it again. See [versioning](docs/versioning.md) and [image delivery](docs/image-delivery.md).

## Development and contribution

Install the pinned dependencies into an isolated Python environment and run the test suite:

```sh
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
```

Use mock integrations and synthetic accounts for tests; never commit a real `.env`, provider credentials, production URLs, or customer data. Validate environment ownership, authorisation and egress safety for any new provider. Keep security and usability checks intact when changing the app.

Independent NZ business registration data, product identity matching, verified alternative listings, and measured live provider performance remain areas for improvement.

## Licence

Released under the [MIT Licence](LICENSE). External services, third-party dependencies and trademarks remain subject to their respective terms.
