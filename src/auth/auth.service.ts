/* eslint-disable @typescript-eslint/no-unsafe-return */
/* eslint-disable @typescript-eslint/no-unsafe-argument */
/* eslint-disable @typescript-eslint/no-unsafe-member-access */
/* eslint-disable @typescript-eslint/no-unsafe-call */
/* eslint-disable @typescript-eslint/no-unsafe-assignment */
import { Injectable, UnauthorizedException } from '@nestjs/common';
import { DatabaseService } from '../database/database.service';
import { SigninDto } from './dto/signin.dto';
import * as bcrypt from 'bcrypt';
import { Prisma, User, AuthProvider } from 'generated/prisma/client';
import { JwtService } from '@nestjs/jwt';
import { generateCodeChallenge } from './utils/pkce.util';
import { ConfigService } from '@nestjs/config';

@Injectable()
export class AuthService {
  constructor(
    private prisma: DatabaseService,
    private jwtService: JwtService,
    private configService: ConfigService,
  ) {}

  async login(data: SigninDto): Promise<any> {
    const user = await this.prisma.user.findUnique({
      where: {
        email: data.email,
      },
    });

    if (!user) {
      throw new UnauthorizedException('Invalid credentials');
    }

    const isPasswordValid = await this.validatePassword(
      data.password,
      user.passwordHash ?? '',
    );

    if (!isPasswordValid) {
      throw new UnauthorizedException('Invalid credentials');
    }

    // Generate access token (simplified - in a real app, you'd use a proper JWT library)
    const accessToken = this.jwtService.sign({
      sub: user.id,
      email: user.email,
    });

    return { accessToken };
  }

  async register(data: Prisma.UserCreateInput): Promise<User> {
    const hashedPassword = await this.hashPassword(data.passwordHash ?? '');
    return this.prisma.user.create({
      data: {
        ...data,
        passwordHash: hashedPassword,
      },
    });
  }

  async saveOAuthState(data: {
    state: string;
    codeVerifier?: string | null;
    provider: AuthProvider;
  }): Promise<void> {
    await this.prisma.oAuthState.create({
      data: {
        state: data.state,
        codeVerifier: data.codeVerifier,
        provider: data.provider,
        expiresAt: new Date(Date.now() + 10 * 60 * 1000), // 10 minutes from now
      },
    });
  }

  async consumeOAuthState(state: string): Promise<{
    codeVerifier?: string | null;
    provider: AuthProvider;
  }> {
    const record = await this.prisma.oAuthState.findUnique({
      where: { state },
    });

    if (!record) {
      throw new UnauthorizedException('Invalid state');
    }

    if (record.expiresAt < new Date()) {
      await this.prisma.oAuthState.delete({
        where: { state },
      });
      throw new UnauthorizedException('State expired');
    }

    await this.prisma.oAuthState.delete({
      where: { state },
    });

    return {
      codeVerifier: record.codeVerifier,
      provider: record.provider,
    };
  }

  async handleGoogleCallback(code: string, state: string): Promise<any> {
    const { codeVerifier } = await this.consumeOAuthState(state);

    const params = new URLSearchParams({
      code,
      client_id: this.configService.get<string>('GOOGLE_CLIENT_ID') || '',
      client_secret:
        this.configService.get<string>('GOOGLE_CLIENT_SECRET') || '',
      redirect_uri: this.configService.get<string>('GOOGLE_REDIRECT_URI') || '',
      grant_type: 'authorization_code',
      code_verifier: codeVerifier || '',
    });

    const response = await fetch('https://oauth2.googleapis.com/token', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: params.toString(),
    });

    const tokens = await response.json();

    const payload = JSON.parse(
      Buffer.from(tokens.id_token.split('.')[1], 'base64url').toString(),
    );
    const user = await this.findOrCreateOAuthUser({
      provider: 'GOOGLE',
      providerAccountId: payload.sub,
      email: payload.email,
      name: payload.name,
    });
    return this.jwtService.sign({
      sub: user.id,
      email: user.email,
    });
  }

  async handleGithubCallback(code: string, state: string): Promise<any> {
    await this.consumeOAuthState(state);

    const params = new URLSearchParams({
      code,
      client_id: this.configService.get<string>('GITHUB_CLIENT_ID') || '',
      client_secret:
        this.configService.get<string>('GITHUB_CLIENT_SECRET') || '',
      redirect_uri: this.configService.get<string>('GITHUB_REDIRECT_URI') || '',
    });

    const response = await fetch(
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
    const { access_token } = await response.json();

    const userResponse = await fetch('https://api.github.com/user', {
      headers: {
        Authorization: `Bearer ${access_token}`,
        'User-Agent': 'OAuth 2.0 Example app',
      },
    });
    const githubUser = await userResponse.json();

    const email =
      githubUser.email ?? (await this.getGithubPrimaryEmail(access_token));

    const user = await this.findOrCreateOAuthUser({
      provider: 'GITHUB',
      providerAccountId: String(githubUser.id),
      email,
      name: githubUser.name ?? githubUser.login,
    });

    return this.jwtService.sign({
      sub: user.id,
      email: user.email,
    });
  }

  async findOrCreateOAuthUser(data: {
    provider: AuthProvider;
    providerAccountId: string;
    email: string;
    name?: string;
  }): Promise<User> {
    const existingUser = await this.prisma.oAuthAccount.findUnique({
      where: {
        provider_providerAccountId: {
          provider: data.provider,
          providerAccountId: data.providerAccountId,
        },
      },
      include: { user: true },
    });

    if (existingUser) {
      return existingUser.user;
    }

    const existingUserByEmail = await this.prisma.user.findUnique({
      where: { email: data.email },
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

    return this.prisma.$transaction(async (tx) => {
      const user = await tx.user.create({
        data: {
          email: data.email,
          passwordHash: null,
        },
      });
      await tx.oAuthAccount.create({
        data: {
          provider: data.provider,
          providerAccountId: data.providerAccountId,
          userId: user.id,
        },
      });
      return user;
    });
  }
  getGoogleAuthURL(state: string, codeVerifier: string): string {
    const url = new URL('https://accounts.google.com/o/oauth2/v2/auth');
    const clientId = this.configService.get('GOOGLE_CLIENT_ID');
    const redirectUri = this.configService.get('GOOGLE_REDIRECT_URI');
    const scope = 'openid email profile';
    const codeChallenge = generateCodeChallenge(codeVerifier);

    url.searchParams.set('client_id', clientId);
    url.searchParams.set('redirect_uri', redirectUri);
    url.searchParams.set('scope', scope);
    url.searchParams.set('state', state);
    url.searchParams.set('code_challenge', codeChallenge);
    url.searchParams.set('code_challenge_method', 'S256');
    url.searchParams.set('access_type', 'offline');
    url.searchParams.set('response_type', 'code');

    return url.toString();
  }

  getGithubAuthURL(state: string): string {
    const url = new URL('https://github.com/login/oauth/authorize');
    const clientId = this.configService.get('GITHUB_CLIENT_ID');
    const redirectUri = this.configService.get('GITHUB_REDIRECT_URI');
    const scope = 'read:user user:email';

    url.searchParams.set('client_id', clientId);
    url.searchParams.set('redirect_uri', redirectUri);
    url.searchParams.set('scope', scope);
    url.searchParams.set('state', state);

    return url.toString();
  }

  private async getGithubPrimaryEmail(accessToken: string): Promise<string> {
    const response = await fetch('https://api.github.com/user/emails', {
      headers: {
        Authorization: `Bearer ${accessToken}`,
        'User-Agent': 'OAuth 2.0 Example app',
      },
    });
    const emails: Array<{
      email: string;
      primary: boolean;
      verified: boolean;
    }> = await response.json();
    const primary = emails.find((e) => e.primary && e.verified);
    if (!primary)
      throw new UnauthorizedException(
        'No verified primary email on GitHub account',
      );
    return primary.email;
  }

  private async validatePassword(
    plainPassword: string,
    hashedPassword: string,
  ): Promise<boolean> {
    return bcrypt.compare(plainPassword, hashedPassword);
  }

  private async hashPassword(password: string): Promise<string> {
    const saltRounds = 10;
    return bcrypt.hash(password, saltRounds);
  }
}
