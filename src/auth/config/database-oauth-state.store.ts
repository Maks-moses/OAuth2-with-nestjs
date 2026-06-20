import type { Request } from 'express';
import { AuthProvider } from 'generated/prisma/client';
import { AuthService } from '../auth.service';
import {
  consumeOAuthStateCookie,
  setOAuthStateCookie,
} from '../utils/oauth-state-cookie.util';
import { generateState } from '../utils/pkce.util';

export type OAuthStateContext = {
  nonce?: string;
};

export const OAUTH_STATE_CONTEXT: unique symbol = Symbol('oauth-state-context');

export type OAuthRequest = Request & {
  [OAUTH_STATE_CONTEXT]?: OAuthStateContext;
};

type StoreCallback = (error: Error | null, state?: string) => void;
type VerifyCallback = (
  error: Error | null,
  ok?: boolean | string,
  state?: unknown,
) => void;

export class DatabaseOAuthStateStore {
  constructor(
    private readonly authService: AuthService,
    private readonly provider: AuthProvider,
    private readonly cookieName: string,
    private readonly secureCookies: boolean,
  ) {}

  store(
    request: Request,
    codeVerifier: string,
    context: OAuthStateContext | undefined,
    _meta: unknown,
    callback: StoreCallback,
  ): void {
    const state = generateState();

    void this.authService
      .saveOAuthState({
        state,
        codeVerifier,
        nonce: context?.nonce,
        provider: this.provider,
      })
      .then(() => {
        if (!request.res) {
          throw new Error('OAuth response is unavailable');
        }

        setOAuthStateCookie(
          request.res,
          this.cookieName,
          state,
          this.secureCookies,
        );
        callback(null, state);
      })
      .catch((error: unknown) => {
        callback(
          error instanceof Error ? error : new Error('Failed to store state'),
        );
      });
  }

  verify(
    request: OAuthRequest,
    providedState: string,
    _meta: unknown,
    callback: VerifyCallback,
  ): void {
    if (
      !request.res ||
      !consumeOAuthStateCookie(
        request,
        request.res,
        this.cookieName,
        providedState,
        this.secureCookies,
      )
    ) {
      callback(null, false, {
        message: 'Unable to verify the OAuth authorization state',
      });
      return;
    }

    void this.authService
      .consumeOAuthState(providedState, this.provider)
      .then(({ codeVerifier, nonce }) => {
        if (!codeVerifier) {
          callback(null, false, {
            message: 'The PKCE code verifier is missing',
          });
          return;
        }

        request[OAUTH_STATE_CONTEXT] = { nonce: nonce ?? undefined };
        callback(null, codeVerifier);
      })
      .catch((error: unknown) => {
        callback(
          error instanceof Error ? error : new Error('Failed to verify state'),
        );
      });
  }
}
