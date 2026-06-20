import type { CookieOptions, Request, Response } from 'express';
import { parse } from 'cookie';

export const AUTH_SESSION_COOKIE = 'sso_session';
export const DEFAULT_AUTH_COOKIE_MAX_AGE_MS = 15 * 60 * 1000;

function authCookieOptions(secure: boolean, maxAge?: number): CookieOptions {
  return {
    httpOnly: true,
    secure,
    sameSite: 'lax',
    path: '/',
    ...(maxAge ? { maxAge } : {}),
  };
}

export function setAuthSessionCookie(
  response: Response,
  token: string,
  secure: boolean,
  maxAge: number,
): void {
  response.cookie(
    AUTH_SESSION_COOKIE,
    token,
    authCookieOptions(secure, maxAge),
  );
}

export function clearAuthSessionCookie(
  response: Response,
  secure: boolean,
): void {
  response.clearCookie(AUTH_SESSION_COOKIE, authCookieOptions(secure));
}

export function getAuthSessionToken(request: Request): string | null {
  return parse(request.headers.cookie ?? '')[AUTH_SESSION_COOKIE] ?? null;
}
