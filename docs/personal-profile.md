# Personal profile

Signed-in members and administrators can open Profile to maintain their own provider credentials. Their displayed identity comes from the existing OIDC-observed identity; roles remain controlled by the configured identity provider.

Personal credentials override global provider credentials (including environment-provided global defaults) for that account's own jobs only. The administrator continues to control enabled providers, provider endpoints, renderer order, quotas and cost limits. A saved credential does not enable a provider. Removing it reverts to the global default; an explicit blank value is not a removal. Credentials are write-only, encrypted with the deployment settings key, and bound to the authenticated owner.

The worker resolves credentials when it claims a job. Jobs submitted before changing a credential may use the latest profile if still queued. A job already running uses its existing snapshot. Jobs using personal credentials bypass the shared evidence cache; changes also invalidate reuse of that account's recently finished investigation. Credentials are not returned in profile or report responses.
