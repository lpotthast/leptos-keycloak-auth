# TODO

## Keep the tokens out of `localStorage`

The library keeps the tokens of a session in `localStorage`, so every script that runs at the app's origin can read
them. Only the app's Content Security Policy keeps a foreign script from running there and taking the tokens.

The alternative keeps the access token and the ID token only in memory, and the refresh token in a cookie that scripts
cannot read (`HttpOnly`, `Secure`, `SameSite=Strict`). A script at the origin then finds no token in any storage. After
a reload, the library gets new tokens with the cookie's refresh token. The browser sends the cookie only to the server
that set it, so the app's server, or a proxy at the app's origin, has to receive the refresh token from Keycloak, set
the cookie and exchange the refresh token for new tokens. Tabs of the same app no longer share their tokens through
`localStorage`, so each tab gets its own access token with the refresh token.
