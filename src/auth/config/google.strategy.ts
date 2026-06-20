import { Injectable, Logger, UnauthorizedException } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { PassportStrategy } from '@nestjs/passport';
import {
  GoogleCallbackParameters,
  Strategy,
  StrategyOptionsWithRequest,
} from 'passport-google-oauth20';
import { User } from 'generated/prisma/client';
import { AuthService } from '../auth.service';
import {
  DatabaseOAuthStateStore,
  OAUTH_STATE_CONTEXT,
  OAuthRequest,
} from './database-oauth-state.store';
import { generateState } from '../utils/pkce.util';

@Injectable()
export class GoogleStrategy extends PassportStrategy(Strategy, 'google', 6) {
  constructor(
    config: ConfigService,
    private readonly authService: AuthService,
  ) {
    const callbackURL = config.getOrThrow<string>(
      'GOOGLE_PASSPORT_REDIRECT_URI',
    );
    const options = {
      clientID: config.getOrThrow<string>('GOOGLE_CLIENT_ID'),
      clientSecret: config.getOrThrow<string>('GOOGLE_CLIENT_SECRET'),
      callbackURL,
      scope: ['openid', 'email', 'profile'],
      state: true,
      pkce: true,
      store: new DatabaseOAuthStateStore(
        authService,
        'GOOGLE',
        'oauth_state_passport_google',
        config.get<string>('NODE_ENV') === 'production',
      ),
      passReqToCallback: true,
    };

    super(options as unknown as StrategyOptionsWithRequest);
    new Logger(GoogleStrategy.name).log(
      `Passport redirect URI: ${callbackURL}`,
    );
  }

  authorizationParams(options: Record<string, unknown>): object {
    const nonce = generateState();
    options.state = { nonce };

    return {
      ...super.authorizationParams(options),
      nonce,
    };
  }

  async validate(
    request: OAuthRequest,
    _accessToken: string,
    _refreshToken: string,
    params: GoogleCallbackParameters,
  ): Promise<User> {
    const nonce = request[OAUTH_STATE_CONTEXT]?.nonce;

    if (!params.id_token || !nonce) {
      throw new UnauthorizedException(
        'Google did not return the expected identity data',
      );
    }

    const identity = await this.authService.verifyGoogleIdToken(
      params.id_token,
      nonce,
    );

    return this.authService.findOrCreateOAuthUser({
      provider: 'GOOGLE',
      providerAccountId: identity.providerAccountId,
      email: identity.email,
      emailVerified: identity.emailVerified,
      name: identity.name,
    });
  }
}
