# ShopSleuth versioning

ShopSleuth uses [Semantic Versioning 2.0](https://semver.org/spec/v2.0.0.html). The authoritative version is the Git release tag, `vMAJOR.MINOR.PATCH`, not the rolling image tag. Initial public release: `v0.2.0`.

After CI passes for a merged application change on the default branch, the release planner creates a tag at the verified commit and dispatches promotion of the matching AMD64 image. The version alias must match the already-built commit digest; the repo does not rebuild that image for the tag. A GitHub release is created after promotion. Documentation-only changes, automated dependency PRs and PRs marked `[skip release]` do not cut releases by themselves. The ordinary main image workflow is unchanged.

Default releases are patch bumps. Add `Version bump: minor` or `Version bump: major` on its own line in the PR body when appropriate. Add a `## Release notes` section for user-facing changes. For deployment or rollback, choose the published image by digest.

If promotion fails, verify the matching main image succeeded, then rerun promotion on the existing release tag rather than moving the tag or making a new version.
