# Upstream Authentication Providers

Rauthy supports upstream authentication providers such as GitHub and Telegram.

## Telegram

In BotFather's **Login Widget** settings, register your Rauthy callback URL
(`https://sso.example.com/auth/v1/providers/callback`) and select **RS256** signing.

In Rauthy's admin UI, choose **Providers → Add New → OIDC** and run **Lookup** for
`https://oauth.telegram.org`. Enter the Client ID and Client Secret from BotFather. Use the
`openid profile` scope, enable PKCE and Client Secret Basic, and leave UserInfo empty. Enable
**Auto-Onboarding** on the saved provider to allow sign-ups. Keep **Auto-Link** disabled.

Rauthy assigns new users an unverified `@telegram.invalid` address based on their local user ID.
Users can replace it with a real address in their account settings. Later Telegram logins
keep the email and verification status stored in Rauthy.

## Direct Login with `idp_hint`

Rauthy supports the `idp_hint` query parameter in the OIDC authorization request.
When this parameter is provided with the ID of an upstream authentication provider, Rauthy will
automatically redirect the user to that provider's login page, bypassing the Rauthy login selection.

For example, if you have a GitHub provider with the ID `github` configured:
`GET /auth/v1/oidc/authorize?client_id=...&idp_hint=github`

This is useful if you want to provide a "Login with GitHub" button directly in your application
that skips the intermediate Rauthy login selection page.
The `idp_hint` value must match the `ID` of the provider as configured in the Admin UI.
