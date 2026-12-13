# Changelog

## Unreleased

- **Added**
  - (placeholder)

- **Changed**
  - (placeholder)

- **Fixed**
  - (placeholder)

- **Security**
  - (placeholder)

## [0.1.12] - 2026-12-13

- Refresh npm dependency lockfile to current supported stable versions (weekly maintenance, 2026-12-13). Refresh published Plasius package baselines after upstream releases.

- **Added**
  - (placeholder)

- **Changed**
  - (placeholder)

- **Fixed**
  - (placeholder)

- **Security**
  - (placeholder)

## [0.1.11] - 2026-12-06

- Refresh npm dependency lockfile to current supported stable versions (weekly maintenance, 2026-12-06). Refresh published Plasius package baselines after upstream releases.

- **Added**
  - (placeholder)

- **Changed**
  - (placeholder)

- **Fixed**
  - (placeholder)

- **Security**
  - (placeholder)

## [0.1.10] - 2026-11-22

- Refresh supported npm dependency and security tooling baselines; preserve runtime API contracts (weekly maintenance, 2026-11-22).

- Refresh npm dependency lockfile to current supported stable versions (weekly maintenance, 2026-10-25). Refresh published Plasius package baselines after upstream releases.

- **Added**
  - (placeholder)

- **Changed**
  - (placeholder)

- **Fixed**
  - (placeholder)

- **Security**
  - (placeholder)

## [0.1.9] - 2026-10-21

- **Added**
  - (placeholder)

- **Changed**
  - (placeholder)

- **Fixed**
  - Restore approved self-hosted, trusted-push-only CI with explicit runner-group
    admission, bounded jobs, clean installs, non-persistent credentials and final
    package checks; retain hosted production OIDC publication and exact-SHA gates.

- **Security**
  - (placeholder)

## [0.1.8] - 2026-10-18

- Refresh npm dependency lockfile to current supported stable versions (weekly maintenance, 2026-10-18). Refresh published Plasius package baselines after upstream releases.

- **Added**
  - (placeholder)

- **Changed**
  - (placeholder)

- **Fixed**
  - (placeholder)

- **Security**
  - (placeholder)

## [0.1.7] - 2026-10-11

- Refresh npm dependency lockfile to current supported stable versions (weekly maintenance, 2026-10-11). Refresh published Plasius package baselines after upstream releases.

- **Added**
  - (placeholder)

- **Changed**
  - (placeholder)

- **Fixed**
  - (placeholder)

- **Security**
  - (placeholder)

## [0.1.6] - 2026-10-04

- Refresh npm dependency lockfile to current supported stable versions (weekly maintenance, 2026-10-04). Refresh published Plasius package baselines after upstream releases.

- **Added**
  - (placeholder)

- **Changed**
  - (placeholder)

- **Fixed**
  - (placeholder)

- **Security**
  - (placeholder)

## [0.1.5] - 2026-09-27

- Refresh npm dependency lockfile to current supported stable versions (weekly maintenance, 2026-09-27). Refresh published Plasius package baselines after upstream releases.

- **Added**
  - (placeholder)

- **Changed**
  - (placeholder)

- **Fixed**
  - (placeholder)

- **Security**
  - (placeholder)

## [0.1.4] - 2026-09-20

- Refresh npm dependency lockfile to current supported stable versions (weekly maintenance, 2026-09-20). Refresh published Plasius package baselines after upstream releases.

- **Added**
  - (placeholder)

- **Changed**
  - (placeholder)

- **Fixed**
  - (placeholder)

- **Security**
  - (placeholder)

## [0.1.3] - 2026-09-13

### Changed
- Refresh compatible npm dependencies from the registry for the weekly dependency maintenance wave.


- **Added**
  - (placeholder)

- **Changed**
  - Bound npm publication to the exact prepared `main` commit after successful push-triggered CI.
  - (placeholder)

- **Fixed**
  - Added exact-commit CI dispatch and disabled package-manager cache finalization in both hosted validation jobs.
  - (placeholder)

- **Security**
  - Removed the npm write-token path, added a fail-closed npm 11.5.1-or-newer OIDC guard, and denied fork PR code access to reviewed CI.
  - Pinned patched transitive npm dependencies to clear the current audit baseline.
  - Moved reviewed CI to explicit GitHub-hosted runners while retaining the same-repository pull-request guard.
  - Added fail-closed source and npm-package admission for the administrative contributor registry and pinned the CI/CD runtime to Node.js 24.18.0 LTS.
  - Pinned patched transitive build-tool dependencies for the current npm audit advisories.
  - (placeholder)

## [0.1.2] - 2026-07-13

- **Added**
  - (placeholder)

- **Changed**
  - Raised the minimum `@plasius/oauth2-core` dependency to `^0.1.1` so fresh
    installs and retained lockfiles consume the RFC-remediated core release for
    task `#4`.

- **Fixed**
  - (placeholder)

- **Security**
  - (placeholder)

## [0.1.1] - 2026-07-12

- **Added**
  - (placeholder)

- **Changed**
  - Access-token JWTs now use and require RFC 9068 `typ: at+jwt`.
  - DPoP-required configuration now fails closed instead of advertising an
    incomplete RFC 9449 implementation.

- **Fixed**
  - Confidential clients must authenticate before token exchange, and
    unsupported authorization response types now return
    `unsupported_response_type`.

- **Security**
  - (placeholder)

## [0.1.0] - 2026-07-02

- Added the initial zero-trust OAuth 2.1 issuer/resource-server engine.


[0.1.0]: https://github.com/Plasius-LTD/oauth2-issuer/releases/tag/v0.1.0
[0.1.1]: https://github.com/Plasius-LTD/oauth2-issuer/releases/tag/v0.1.1
[0.1.2]: https://github.com/Plasius-LTD/oauth2-issuer/releases/tag/v0.1.2
[0.1.3]: https://github.com/Plasius-LTD/oauth2-issuer/releases/tag/v0.1.3
[0.1.4]: https://github.com/Plasius-LTD/oauth2-issuer/releases/tag/v0.1.4
[0.1.5]: https://github.com/Plasius-LTD/oauth2-issuer/releases/tag/v0.1.5
[0.1.6]: https://github.com/Plasius-LTD/oauth2-issuer/releases/tag/v0.1.6
[0.1.7]: https://github.com/Plasius-LTD/oauth2-issuer/releases/tag/v0.1.7
[0.1.8]: https://github.com/Plasius-LTD/oauth2-issuer/releases/tag/v0.1.8
[0.1.9]: https://github.com/Plasius-LTD/oauth2-issuer/releases/tag/v0.1.9
[0.1.10]: https://github.com/Plasius-LTD/oauth2-issuer/releases/tag/v0.1.10
[0.1.11]: https://github.com/Plasius-LTD/oauth2-issuer/releases/tag/v0.1.11
[0.1.12]: https://github.com/Plasius-LTD/oauth2-issuer/releases/tag/v0.1.12
