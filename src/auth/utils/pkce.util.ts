import { randomBytes, createHash } from 'crypto';

export function generateState(length: number = 32): string {
  return randomBytes(length).toString('base64url');
}

export function generateCodeVerifier(length: number = 43): string {
  return randomBytes(length).toString('base64url');
}

export function generateCodeChallenge(codeVerifier: string): string {
  const hash = createHash('sha256').update(codeVerifier).digest('base64url');
  return hash;
}
