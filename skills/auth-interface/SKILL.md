---
name: auth-interface
description: AntelopeJS interface for token-based authentication - signing and verifying auth tokens (SignRaw, ValidateRaw, SignServerResponse) and injecting the verified payload into interface-api controllers via the @Authentication decorator or custom decorators from CreateAuthDecorator. Use when code imports "@antelopejs/interface-auth", when securing controller routes, generating or validating auth/JWT tokens, injecting authenticated user data into handler parameters, or when implementing an auth provider for internal.Verify/internal.Sign.
category: antelopejs-interface
tags: [antelopejs, auth, jwt, tokens, decorators]
---

# @antelopejs/interface-auth

Token authentication for AntelopeJS modules. Two layers:

- **Proxy crossings** (need a provider module loaded, e.g. a JWT module): `internal.Verify` and `internal.Sign`, wrapped by `SignRaw`, `ValidateRaw`, and `SignServerResponse`. Always async.
- **Consumer-side helpers** (no crossing by themselves): `Authentication` and `CreateAuthDecorator`, which build parameter providers on top of `@antelopejs/interface-api`.

## Imports

All symbols come from the package root (the exports map exposes no other code subpaths):

```ts
import {
  Authentication,
  CreateAuthDecorator,
  PublicRoute,
  SignRaw,
  ValidateRaw,
  SignServerResponse,
  internal, // provider side only
  type AuthClaims,
  type AuthSource,
  type AuthVerifier,
  type AuthValidator,
  type JsonObject,
  type JsonValue,
  type SignOptions,
  type VerifyOptions,
  type CookieOptions,
} from "@antelopejs/interface-auth";
```

`@antelopejs/interface-api` and `@antelopejs/interface-core` are peerDependencies — the consuming module must have them installed.

## Consuming

```ts
import { Controller, Get, Post } from "@antelopejs/interface-api";
import { Authentication, SignRaw } from "@antelopejs/interface-auth";

interface LibrarianSession {
  id: string;
  branch: string;
}

class LibrarianController extends Controller("/librarians") {
  @Post("login")
  async login() {
    // Sign a payload into a token (proxy call to the auth provider)
    return SignRaw({ id: "lib-7", branch: "riverside" }, { expiresIn: "1h" });
  }

  @Get("desk")
  async getDesk(@Authentication() librarian: LibrarianSession) {
    // Token was read from the request, verified, and injected
    return { id: librarian.id, branch: librarian.branch };
  }
}
```

Custom pipelines use `CreateAuthDecorator({ source?, authenticator?, authenticatorOptions?, validator? })`; the callbacks run as `source(req, res)` → `authenticator(data, authenticatorOptions)` → `validator(data)` → injected parameter. Without an `authenticator` the validator receives an `AuthClaims`; with one it receives what the authenticator returns.

`ValidateRaw` has no type parameter: it returns `AuthClaims` (`string | JsonObject`). To read fields, parse the claims once, in a custom `authenticator` (`async (token, options) => parseSession(await ValidateRaw(token, options))`) or at the call site.

Mark a route that answers signed-out callers on purpose, such as a webhook, a health check or data for a public website, with `@PublicRoute("why it is public")` on the method. `ajs doctor` reports every route that has neither a guard nor this marker, and an empty reason. The marker protects nothing: ask the user before you choose it over a guard. On a controller class it also marks the routes added later.

## Providing

An auth backend module implements the two proxy points:

```ts
import { ImplementInterface } from "@antelopejs/interface-core";
import { internal } from "@antelopejs/interface-auth";

ImplementInterface(internal, {
  Verify: (token, options) => decodeAndVerify(token, options), // return the AuthClaims (string or JSON object), throw on invalid
  Sign: (data, options) => signToken(data, options), // return token string
});
```

Declare `"antelopeJs": { "implements": ["@antelopejs/interface-auth"] }` in the provider's package.json. `ajs module test` then runs this package's conformance suite against the provider; add `chai` 4 to its devDependencies.

A provider may refuse to sign, for example when an identity provider holds the private key. It still implements `Sign`, as a function that rejects with an error saying where tokens come from. The suite signs its tokens with `SignRaw`, so such a provider supplies its own in the `setup` of its test project:

- `ANTELOPE_AUTH_TEST_TOKEN`: a token it accepts.
- `ANTELOPE_AUTH_TEST_TOKEN_EXPIRED`: a token it refuses only because it expired.
- `ANTELOPE_AUTH_TEST_CLAIMS`: a JSON object of claims the accepted token carries.

## Gotchas

- The data passed to `SignRaw` / `SignServerResponse` is a `string`, a `Buffer` or a `JsonObject`. A `Date`, a class instance or an `interface`-typed object (no index signature) is a compile error; convert it or use a `type` alias. `undefined`-valued keys are accepted.
- `SignRaw` / `ValidateRaw` / `SignServerResponse` are interface proxy calls: they return Promises and only resolve once a provider module is attached. While a provider module is loaded but not yet attached, earlier calls are queued, not failed — always `await`. But when no loaded module provides the interface (e.g. a stubbed `optionalDependencies` entry), the core neutralizes the proxies and those calls reject instead of queuing.
- Default token source (`internal.defaultSource`): the `x-antelopejs-auth` request header, falling back to the `ANTELOPEJS_AUTH` cookie. `SignServerResponse` sets that same cookie via `Set-Cookie`.
- `@Authentication(validator?)` accepts an optional validator at the use site; it overrides any validator configured in `CreateAuthDecorator`.
- Decorators from `CreateAuthDecorator` (including `Authentication`) apply to parameters, properties, and whole classes (class-level registers a provider for the controller) — NOT to methods; decorating a method silently registers nothing and can break other parameter decorators on that handler.
- `expiresIn` / `notBefore` (SignOptions) and `maxAge` (VerifyOptions) accept a number of seconds or a timespan string such as `"1h"`.
- `SignRaw` and `SignServerResponse` reject when the loaded provider only verifies tokens. Get the token from its issuer instead.
- Rejection is exception-based: a failed verification or validator throws, it does not return `undefined`.

## Deeper reference

See this package's `docs/` chapters — Introduction, Authentication Basics, Token Handling, Parameter Decoration, Implement a Provider — and the shipped `dist/index.d.ts` for full TSDoc signatures. Do not duplicate them here.
