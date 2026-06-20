import { Injectable, UnauthorizedException } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { JwtService } from '@nestjs/jwt';
import { OAuth2Client } from 'google-auth-library';
import { AuthProvider, Prisma, User } from 'generated/prisma/client';
import * as bcrypt from 'bcrypt';
import { DatabaseService } from '../database/database.service';
import { SigninDto } from './dto/signin.dto';
import { generateCodeChallenge } from './utils/pkce.util';

type GoogleTokenResponse = {
  id_token?: string;
};

type GithubTokenResponse = {
  access_token?: string;
  error?: string;
};

type GithubUserResponse = {
  id: number;
  login: string;
  name: string | null;
};

type GithubEmail = {
  email: string;
  primary: boolean;
  verified: boolean;
};

type GoogleIdentity = {
  providerAccountId: string;
  email: string;
  emailVerified: boolean;
  name?: string;
};

type OAuthStateSnapshot = {
  codeVerifier: string | null;
  nonce: string | null;
  provider: AuthProvider;
  expiresAt: Date;
};

@Injectable()
export class AuthService {
  private readonly googleOAuthClient: OAuth2Client;

  constructor(
    private readonly prisma: DatabaseService,
    private readonly jwtService: JwtService,
    private readonly configService: ConfigService,
  ) {
    this.googleOAuthClient = new OAuth2Client(
      this.configService.getOrThrow<string>('GOOGLE_CLIENT_ID'),
    );
  }

  async login(data: SigninDto): Promise<{ accessToken: string }> {
    const user = await this.prisma.user.findUnique({
      where: {
        email: data.email.toLowerCase(),
      },
    });

    if (!user?.passwordHash) {
      throw new UnauthorizedException('Invalid credentials');
    }

    const isPasswordValid = await this.validatePassword(
      data.password,
      user.passwordHash,
    );

    if (!isPasswordValid) {
      throw new UnauthorizedException('Invalid credentials');
    }

    return { accessToken: this.issueAccessToken(user) };
  }

  async register(data: Prisma.UserCreateInput): Promise<User> {
    const hashedPassword = await this.hashPassword(data.passwordHash ?? '');

    return this.prisma.user.create({
      data: {
        ...data,
        email: data.email.toLowerCase(),
        passwordHash: hashedPassword,
      },
    });
  }

  issueAccessToken(user: Pick<User, 'id' | 'email'>): string {
    return this.jwtService.sign({
      sub: user.id,
      email: user.email,
    });
  }

  async saveOAuthState(data: {
    state: string;
    codeVerifier: string;
    nonce?: string;
    provider: AuthProvider;
  }): Promise<void> {
    await this.prisma.oAuthState.create({
      data: {
        state: data.state,
        codeVerifier: data.codeVerifier,
        nonce: data.nonce,
        provider: data.provider,
        expiresAt: new Date(Date.now() + 10 * 60 * 1000),
      },
    });
  }

  async consumeOAuthState(
    state: string,
    expectedProvider: AuthProvider,
  ): Promise<{
    codeVerifier: string | null;
    nonce: string | null;
  }> {
    const record = await this.deleteOAuthState(state);

    if (record.provider !== expectedProvider) {
      throw new UnauthorizedException('OAuth provider mismatch');
    }

    if (record.expiresAt < new Date()) {
      throw new UnauthorizedException('OAuth state expired');
    }

    return {
      codeVerifier: record.codeVerifier,
      nonce: record.nonce,
    };
  }

  async handleGoogleCallback(code: string, state: string): Promise<User> {
    const { codeVerifier, nonce } = await this.consumeOAuthState(
      state,
      'GOOGLE',
    );

    if (!codeVerifier || !nonce) {
      throw new UnauthorizedException('Google PKCE data is missing');
    }

    const params = new URLSearchParams({
      code,
      client_id: this.configService.getOrThrow<string>('GOOGLE_CLIENT_ID'),
      client_secret: this.configService.getOrThrow<string>(
        'GOOGLE_CLIENT_SECRET',
      ),
      redirect_uri: this.configService.getOrThrow<string>(
        'GOOGLE_REDIRECT_URI',
      ),
      grant_type: 'authorization_code',
      code_verifier: codeVerifier,
    });

    const response = await fetch('https://oauth2.googleapis.com/token', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: params.toString(),
    });
    const tokens = await this.readProviderResponse<GoogleTokenResponse>(
      response,
      'Google token exchange',
    );

    if (!tokens.id_token) {
      throw new UnauthorizedException('Google did not return an ID token');
    }

    const identity = await this.verifyGoogleIdToken(tokens.id_token, nonce);
    const user = await this.findOrCreateOAuthUser({
      provider: 'GOOGLE',
      ...identity,
    });

    return user;
  }

  async handleGithubCallback(code: string, state: string): Promise<User> {
    const { codeVerifier } = await this.consumeOAuthState(state, 'GITHUB');

    if (!codeVerifier) {
      throw new UnauthorizedException('GitHub PKCE data is missing');
    }

    const params = new URLSearchParams({
      code,
      client_id: this.configService.getOrThrow<string>('GITHUB_CLIENT_ID'),
      client_secret: this.configService.getOrThrow<string>(
        'GITHUB_CLIENT_SECRET',
      ),
      redirect_uri: this.configService.getOrThrow<string>(
        'GITHUB_REDIRECT_URI',
      ),
      code_verifier: codeVerifier,
    });

    const tokenResponse = await fetch(
      'https://github.com/login/oauth/access_token',
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Accept: 'application/json',
        },
        body: params.toString(),
      },
    );
    const token = await this.readProviderResponse<GithubTokenResponse>(
      tokenResponse,
      'GitHub token exchange',
    );

    if (!token.access_token || token.error) {
      throw new UnauthorizedException('GitHub token exchange failed');
    }

    const userResponse = await fetch('https://api.github.com/user', {
      headers: this.githubHeaders(token.access_token),
    });
    const githubUser = await this.readProviderResponse<GithubUserResponse>(
      userResponse,
      'GitHub profile request',
    );
    const email = await this.getGithubPrimaryEmail(token.access_token);

    const user = await this.findOrCreateOAuthUser({
      provider: 'GITHUB',
      providerAccountId: String(githubUser.id),
      email,
      emailVerified: true,
      name: githubUser.name ?? githubUser.login,
    });

    return user;
  }

  async verifyGoogleIdToken(
    idToken: string,
    expectedNonce: string,
  ): Promise<GoogleIdentity> {
    try {
      const ticket = await this.googleOAuthClient.verifyIdToken({
        idToken,
        audience: this.configService.getOrThrow<string>('GOOGLE_CLIENT_ID'),
      });
      const payload = ticket.getPayload();

      if (
        !payload?.sub ||
        !payload.email ||
        payload.email_verified !== true ||
        payload.nonce !== expectedNonce
      ) {
        throw new UnauthorizedException('Invalid Google identity claims');
      }

      return {
        providerAccountId: payload.sub,
        email: payload.email.toLowerCase(),
        emailVerified: true,
        name: payload.name,
      };
    } catch (error) {
      if (error instanceof UnauthorizedException) {
        throw error;
      }

      throw new UnauthorizedException('Google ID token verification failed');
    }
  }

  async findOrCreateOAuthUser(data: {
    provider: AuthProvider;
    providerAccountId: string;
    email: string;
    emailVerified: boolean;
    name?: string;
  }): Promise<User> {
    if (!data.emailVerified || !data.email) {
      throw new UnauthorizedException('A verified provider email is required');
    }

    const normalizedEmail = data.email.toLowerCase();
    const existingAccount = await this.prisma.oAuthAccount.findUnique({
      where: {
        provider_providerAccountId: {
          provider: data.provider,
          providerAccountId: data.providerAccountId,
        },
      },
      include: { user: true },
    });

    if (existingAccount) {
      return existingAccount.user;
    }

    const existingUserByEmail = await this.prisma.user.findUnique({
      where: { email: normalizedEmail },
    });

    if (existingUserByEmail) {
      await this.prisma.oAuthAccount.create({
        data: {
          provider: data.provider,
          providerAccountId: data.providerAccountId,
          userId: existingUserByEmail.id,
        },
      });
      return existingUserByEmail;
    }

    return this.prisma.$transaction(async (transaction) => {
      const user = await transaction.user.create({
        data: {
          email: normalizedEmail,
          passwordHash: null,
        },
      });
      await transaction.oAuthAccount.create({
        data: {
          provider: data.provider,
          providerAccountId: data.providerAccountId,
          userId: user.id,
        },
      });
      return user;
    });
  }

  getGoogleAuthURL(state: string, codeVerifier: string, nonce: string): string {
    const url = new URL('https://accounts.google.com/o/oauth2/v2/auth');

    url.searchParams.set(
      'client_id',
      this.configService.getOrThrow<string>('GOOGLE_CLIENT_ID'),
    );
    url.searchParams.set(
      'redirect_uri',
      this.configService.getOrThrow<string>('GOOGLE_REDIRECT_URI'),
    );
    url.searchParams.set('scope', 'openid email profile');
    url.searchParams.set('state', state);
    url.searchParams.set('code_challenge', generateCodeChallenge(codeVerifier));
    url.searchParams.set('code_challenge_method', 'S256');
    url.searchParams.set('nonce', nonce);
    url.searchParams.set('response_type', 'code');

    return url.toString();
  }

  getGithubAuthURL(state: string, codeVerifier: string): string {
    const url = new URL('https://github.com/login/oauth/authorize');

    url.searchParams.set(
      'client_id',
      this.configService.getOrThrow<string>('GITHUB_CLIENT_ID'),
    );
    url.searchParams.set(
      'redirect_uri',
      this.configService.getOrThrow<string>('GITHUB_REDIRECT_URI'),
    );
    url.searchParams.set('scope', 'read:user user:email');
    url.searchParams.set('state', state);
    url.searchParams.set('code_challenge', generateCodeChallenge(codeVerifier));
    url.searchParams.set('code_challenge_method', 'S256');

    return url.toString();
  }

  private async getGithubPrimaryEmail(accessToken: string): Promise<string> {
    const response = await fetch('https://api.github.com/user/emails', {
      headers: this.githubHeaders(accessToken),
    });
    const emails = await this.readProviderResponse<GithubEmail[]>(
      response,
      'GitHub email request',
    );
    const primary = emails.find((email) => email.primary && email.verified);

    if (!primary) {
      throw new UnauthorizedException(
        'No verified primary email exists on the GitHub account',
      );
    }

    return primary.email.toLowerCase();
  }

  private githubHeaders(accessToken: string): Record<string, string> {
    return {
      Authorization: `Bearer ${accessToken}`,
      Accept: 'application/vnd.github+json',
      'X-GitHub-Api-Version': '2022-11-28',
      'User-Agent': 'sso-course-api',
    };
  }

  private async readProviderResponse<T>(
    response: Response,
    operation: string,
  ): Promise<T> {
    let body: unknown;

    try {
      body = await response.json();
    } catch {
      throw new UnauthorizedException(`${operation} returned invalid JSON`);
    }

    if (!response.ok) {
      throw new UnauthorizedException(`${operation} failed`);
    }

    return body as T;
  }

  private async deleteOAuthState(state: string): Promise<OAuthStateSnapshot> {
    try {
      // Deleting first makes state consumption atomic and prevents replay.
      return await this.prisma.oAuthState.delete({
        where: { state },
        select: {
          codeVerifier: true,
          nonce: true,
          provider: true,
          expiresAt: true,
        },
      });
    } catch {
      throw new UnauthorizedException('Invalid or already consumed state');
    }
  }

  private validatePassword(
    plainPassword: string,
    hashedPassword: string,
  ): Promise<boolean> {
    return bcrypt.compare(plainPassword, hashedPassword);
  }

  private hashPassword(password: string): Promise<string> {
    return bcrypt.hash(password, 12);
  }
}
