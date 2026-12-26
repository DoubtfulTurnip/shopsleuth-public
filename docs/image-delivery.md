# Image delivery and Dockge updates

The default Compose file pulls both web and worker from the same published image at `ghcr.io/doubtfulturnip/shopsleuth-public`. The source repository is `DoubtfulTurnip/shopsleuth`; the published package intentionally retains its existing `shopsleuth-public` name so upgrades and pinned rollbacks remain compatible. The image is AMD64. GitHub Actions uses the pinned shared GHCR workflow on app changes to main or explicit runs on main. Trusted SemVer tags promote the verified main build digest rather than building a second image; see [versioning](versioning.md). Regular PRs run tests and advisory checks without publishing images. Docker-build inputs get a read-only build check. No additional dependency bot is needed.

## Deploy from GHCR

1. Authenticate Docker only if your chosen registry requires it; public GHCR packages can be pulled anonymously. Keep credentials out of Git, Compose, and app settings.
2. Check the main or release workflow completed successfully. Use the matching `sha-<short commit>` or release tag to identify the image. Prefer an immutable reference in production: set `SHOPSLEUTH_IMAGE=ghcr.io/doubtfulturnip/shopsleuth-public@sha256:<manifest digest>` and `SHOPSLEUTH_RELEASE=<matching full commit>`. Verify the image’s OCI source and revision labels before promotion. Both services must use that same image.
3. In the existing Docker Compose stack, pull the image, then redeploy only web and worker. Apply the app image settings without replacing ingress, worker network restrictions, OIDC, settings, or volume configuration. Back up Compose and SQLite first, and retain the prior digest for rollback.
4. Check web health, the worker check-in and sign-in redirection. To roll back, restore the previous image and release in the same stack; do not remove the named volume. Restore database state only if required by the particular release.

The repository Compose file uses `:latest` for convenience; release and production stacks should pin a reviewed digest rather than follow a moving tag. GitHub publishing does not automatically restart a deployment.

## Source build for development only

Use `docker compose -f compose.yml -f compose.local.yml build web` followed by `docker compose -f compose.yml -f compose.local.yml up -d --no-build`. The override explicitly uses the local image for both services; do not enable it in a pull-based deployment.
