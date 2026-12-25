"""Plan a ShopSleuth SemVer release from a verified merge's PR metadata."""
import re

TAG = re.compile(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
APP = re.compile(r"^(shopsleuth/|Dockerfile$|\.dockerignore$|requirements\.txt$)")


def plan(pr, paths, tags):
    if not any(APP.search(path) and not path.endswith(".md") for path in paths):
        return None
    user = pr.get("user") or {}
    if user.get("type") == "Bot" or user.get("login", "").lower() in {"renovate", "dependabot"}:
        return None
    body = pr.get("body") or ""
    if "[skip release]" in (pr.get("title", "") + "\n" + body).lower():
        return None
    versions = [tuple(map(int, match.groups())) for tag in tags if (match := TAG.fullmatch(tag))]
    if not versions:
        return "v0.1.0"
    major, minor, patch = max(versions)
    bump = re.search(r"^Version bump:\s*(major|minor|patch)\s*$", body, re.I | re.M)
    kind = bump[1].lower() if bump else "patch"
    if kind == "major":
        return f"v{major + 1}.0.0"
    if kind == "minor":
        return f"v{major}.{minor + 1}.0"
    return f"v{major}.{minor}.{patch + 1}"
