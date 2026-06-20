# OAuth Provider Setup

The manual and Passport implementations intentionally use different callback
routes. Provider dashboards must authorize those routes before sign-in starts.

## Google

Open the Google Cloud Console OAuth 2.0 web client used by this API and add both
entries under **Authorized redirect URIs**:

```text
http://localhost:8000/auth/google/callback
http://localhost:8000/auth/passport/google/callback
```

Google requires an exact match, including scheme, host, port, path, and trailing
slash.

## GitHub

Open the GitHub OAuth App used by this API and set **Authorization callback
URL** to:

```text
http://localhost:8000/auth
```

The API sends one of these redirect URIs:

```text
http://localhost:8000/auth/github/callback
http://localhost:8000/auth/passport/github/callback
```

GitHub permits a redirect path below the configured callback path when the host
and port match. Using `/auth` as the callback base therefore supports both
learning flows with one OAuth App.

After changing either provider dashboard, restart the API and begin a new OAuth
attempt. Do not reuse an authorization page opened before the change.
