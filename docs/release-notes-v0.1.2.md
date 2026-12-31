# v0.1.2

Username sign-in now accepts the official Better Auth token and user response, fetches the full session, and continues to support backends that return a complete session.

Custom JSON requests with an `Encodable` body now encode once and dispatch to the transport, fixing a recursive call that could stall the request.

Both Cloudflare Workers examples now pin Better Auth, the passkey plugin, and the auth CLI to 1.7.32.
The v0.1.1 tag shipped the examples with 1.7.7. The intermediate 1.7.14 update was on main only.

The examples also update Hono, Vitest, Vite and Wrangler. Use Node.js 22.19 or newer for the example tooling.
The development tools pin patched WebSocket and emulator server dependencies.

## Upgrading

- The Swift public API and minimum platform versions are unchanged.
- For email OTP sign-in, request a code with `.signIn` and call `signInWithEmailOTP`.
  Better Auth [1.7.32](https://github.com/better-auth/better-auth/releases/tag/v1.7.32) no longer signs in an already verified user through email verification.
- If upgrading the examples from v0.1.0, apply the [account migration](./release-notes-v0.1.1.md#upgrade-notes) once.
  Review [provider client IDs and Apple audiences](./backend-compatibility.md#tested-server-version) when upgrading from 1.7.7.

## Compatibility checks

The upstream tests now sign in the same verified account twice using fresh email codes.
Regular CI uses the pinned example version. A separate weekly workflow tests the latest stable handler.
