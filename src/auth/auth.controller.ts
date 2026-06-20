import {
  Controller,
  Get,
  Header,
  HttpCode,
  Post,
  Query,
  Req,
  Res,
  UnauthorizedException,
  UseGuards,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import type { Request, Response } from 'express';
import { User } from 'generated/prisma/client';
import { AuthService } from './auth.service';
import { GithubAuthGuard } from './guard/github-auth.guard';
import { GoogleAuthGuard } from './guard/google-auth.guard';
import { JwtAuthGuard } from './guard/jwt-auth.guard';
import {
  clearAuthSessionCookie,
  DEFAULT_AUTH_COOKIE_MAX_AGE_MS,
  setAuthSessionCookie,
} from './utils/auth-session-cookie.util';
import {
  consumeOAuthStateCookie,
  setOAuthStateCookie,
} from './utils/oauth-state-cookie.util';
import { generateCodeVerifier, generateState } from './utils/pkce.util';

type OAuthProvider = 'google' | 'github';
type OAuthFlow = 'manual' | 'passport';

type PassportRequest = Request & {
  user: User;
};

type SessionRequest = Request & {
  user: {
    id: string;
    email: string;
  };
};

@Controller('auth')
export class AuthController {
  private readonly secureCookies: boolean;
  private readonly authCookieMaxAge: number;
  private readonly webUrl: string;

  constructor(
    private readonly authService: AuthService,
    configService: ConfigService,
  ) {
    this.secureCookies = configService.get<string>('NODE_ENV') === 'production';
    const configuredCookieMaxAge = Number(
      configService.get<string>('AUTH_COOKIE_MAX_AGE_MS'),
    );
    this.authCookieMaxAge =
      Number.isFinite(configuredCookieMaxAge) && configuredCookieMaxAge > 0
        ? configuredCookieMaxAge
        : DEFAULT_AUTH_COOKIE_MAX_AGE_MS;
    this.webUrl = configService.get<string>('WEB_URL', 'http://localhost:3000');
  }

  @Get('google')
  async googleAuth(@Res() response: Response): Promise<void> {
    const state = generateState();
    const codeVerifier = generateCodeVerifier();
    const nonce = generateState();

    await this.authService.saveOAuthState({
      state,
      codeVerifier,
      nonce,
      provider: 'GOOGLE',
    });
    setOAuthStateCookie(
      response,
      'oauth_state_manual_google',
      state,
      this.secureCookies,
    );

    response.redirect(
      this.authService.getGoogleAuthURL(state, codeVerifier, nonce),
    );
  }

  @Get('google/callback')
  async googleAuthCallback(
    @Req() request: Request,
    @Query('code') code: string | undefined,
    @Query('state') state: string | undefined,
    @Query('error') error: string | undefined,
    @Res() response: Response,
  ): Promise<void> {
    const callback = this.parseSuccessfulCallback(code, state, error);
    this.assertStateCookie(
      request,
      response,
      'oauth_state_manual_google',
      callback.state,
    );

    const user = await this.authService.handleGoogleCallback(
      callback.code,
      callback.state,
    );
    this.completeOAuth(response, user, 'google', 'manual');
  }

  @Get('github')
  async githubAuth(@Res() response: Response): Promise<void> {
    const state = generateState();
    const codeVerifier = generateCodeVerifier();

    await this.authService.saveOAuthState({
      state,
      codeVerifier,
      provider: 'GITHUB',
    });
    setOAuthStateCookie(
      response,
      'oauth_state_manual_github',
      state,
      this.secureCookies,
    );

    response.redirect(this.authService.getGithubAuthURL(state, codeVerifier));
  }

  @Get('github/callback')
  async githubAuthCallback(
    @Req() request: Request,
    @Query('code') code: string | undefined,
    @Query('state') state: string | undefined,
    @Query('error') error: string | undefined,
    @Res() response: Response,
  ): Promise<void> {
    const callback = this.parseSuccessfulCallback(code, state, error);
    this.assertStateCookie(
      request,
      response,
      'oauth_state_manual_github',
      callback.state,
    );

    const user = await this.authService.handleGithubCallback(
      callback.code,
      callback.state,
    );
    this.completeOAuth(response, user, 'github', 'manual');
  }

  @Get('passport/google')
  @UseGuards(GoogleAuthGuard)
  googlePassportAuth(): void {}

  @Get('passport/google/callback')
  @UseGuards(GoogleAuthGuard)
  googlePassportCallback(
    @Req() request: PassportRequest,
    @Res() response: Response,
  ): void {
    this.completeOAuth(response, request.user, 'google', 'passport');
  }

  @Get('passport/github')
  @UseGuards(GithubAuthGuard)
  githubPassportAuth(): void {}

  @Get('passport/github/callback')
  @UseGuards(GithubAuthGuard)
  githubPassportCallback(
    @Req() request: PassportRequest,
    @Res() response: Response,
  ): void {
    this.completeOAuth(response, request.user, 'github', 'passport');
  }

  @Get('session')
  @Header('Cache-Control', 'no-store')
  @UseGuards(JwtAuthGuard)
  getSession(@Req() request: SessionRequest): {
    user: SessionRequest['user'];
  } {
    return { user: request.user };
  }

  @Post('logout')
  @HttpCode(204)
  @Header('Cache-Control', 'no-store')
  logout(@Res() response: Response): void {
    clearAuthSessionCookie(response, this.secureCookies);
    response.send();
  }

  private completeOAuth(
    response: Response,
    user: Pick<User, 'id' | 'email'>,
    provider: OAuthProvider,
    flow: OAuthFlow,
  ): void {
    setAuthSessionCookie(
      response,
      this.authService.issueAccessToken(user),
      this.secureCookies,
      this.authCookieMaxAge,
    );

    const callbackUrl = new URL('/auth/callback', this.webUrl);
    callbackUrl.searchParams.set('provider', provider);
    callbackUrl.searchParams.set('flow', flow);
    response.redirect(callbackUrl.toString());
  }

  private parseSuccessfulCallback(
    code: string | undefined,
    state: string | undefined,
    error: string | undefined,
  ): { code: string; state: string } {
    if (error) {
      throw new UnauthorizedException(`OAuth authorization failed: ${error}`);
    }

    if (!code || !state) {
      throw new UnauthorizedException(
        'OAuth callback is missing code or state',
      );
    }

    return { code, state };
  }

  private assertStateCookie(
    request: Request,
    response: Response,
    cookieName: string,
    state: string,
  ): void {
    const isValid = consumeOAuthStateCookie(
      request,
      response,
      cookieName,
      state,
      this.secureCookies,
    );

    if (!isValid) {
      throw new UnauthorizedException('OAuth state cookie mismatch');
    }
  }
}
