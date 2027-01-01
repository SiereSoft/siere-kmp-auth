# Kotlin/Wasm OIDC sample verification

Follow [the sample instructions](../sample/README.md#run-openid-connect-on-kotlinwasm) with the disposable Keycloak 26.7.3 realm and the production Wasm distribution.

In Chrome Incognito, Local OIDC opened the Keycloak login form for `siere-wasm-oidc` with S256 and the loopback redirect on port 8082. Closing the popup produced “The sign-in flow was cancelled.” Signing in with the fixture user closed the popup and displayed “Signed in as Siere Demo”. Get fresh session returned “Fresh session ready”. This checks session retrieval, not a forced refresh after expiration.

Sign out displayed “Signed out”. Signing in again succeeded without a password prompt because the Keycloak browser session was still active. The final app sign-out succeeded.

The authorization endpoint returned HTTP 400 for the JS redirect on port 8081 with the Wasm client. Omitting the PKCE challenge method with the registered redirect produced `invalid_request`.

Automated checks passed for the sample on Wasm and JS (23 tests each), auth-oidc on Wasm (14), and sample-jvm-oidc (4). Sample ktlint and detekt passed. The browser flow above was verified manually, outside the unit suites.
