import { timingSafeEqual } from 'crypto';
import type { CookieOptions, Request, Response } from 'express';
import { parse } from 'cookie';

export const OAUTH_STATE_COOKIE_MAX_AGE_MS = 10 * 60 * 1000;

function cookieOptions(secure: boolean): CookieOptions {
  return {
    httpOnly: true,
    secure,
    sameSite: 'lax',
    path: '/auth',
  };
}

export function setOAuthStateCookie(
  response: Response,
  name: string,
  state: string,
  secure: boolean,
): void {
  response.cookie(name, state, {
    ...cookieOptions(secure),
    maxAge: OAUTH_STATE_COOKIE_MAX_AGE_MS,
  });
}

export function consumeOAuthStateCookie(
  request: Request,
  response: Response,
  name: string,
  expectedState: string,
  secure: boolean,
): boolean {
  const actualState = parse(request.headers.cookie ?? '')[name];
  response.clearCookie(name, cookieOptions(secure));

  if (!actualState) {
    return false;
  }

  const actualBuffer = Buffer.from(actualState);
  const expectedBuffer = Buffer.from(expectedState);

  return (
    actualBuffer.length === expectedBuffer.length &&
    timingSafeEqual(actualBuffer, expectedBuffer)
  );
}
