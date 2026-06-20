import { Injectable, Logger, UnauthorizedException } from '@nestjs/common';
import { PassportStrategy } from '@nestjs/passport';
import { Profile, Strategy, StrategyOptions } from 'passport-github2';
import { User } from 'generated/prisma/client';
import { ConfigService } from '@nestjs/config';
import { AuthService } from '../auth.service';
import { DatabaseOAuthStateStore } from './database-oauth-state.store';

type GithubProfile = Omit<Profile, 'emails'> & {
  username?: string;
  emails?: Array<{
    value: string;
    primary: boolean;
    verified: boolean;
  }>;
};

@Injectable()
export class GithubStrategy extends PassportStrategy(Strategy, 'github') {
  constructor(
    config: ConfigService,
    private readonly authService: AuthService,
  ) {
    const callbackURL = config.getOrThrow<string>(
      'GITHUB_PASSPORT_REDIRECT_URI',
    );
    const options = {
      clientID: config.getOrThrow<string>('GITHUB_CLIENT_ID'),
      clientSecret: config.getOrThrow<string>('GITHUB_CLIENT_SECRET'),
      callbackURL,
      scope: ['read:user', 'user:email'],
      scopeSeparator: ' ',
      state: true,
      pkce: true,
      store: new DatabaseOAuthStateStore(
        authService,
        'GITHUB',
        'oauth_state_passport_github',
        config.get<string>('NODE_ENV') === 'production',
      ),
      allRawEmails: true,
      userAgent: 'sso-course-api',
    };

    super(options as unknown as StrategyOptions);
    new Logger(GithubStrategy.name).log(
      `Passport redirect URI: ${callbackURL}`,
    );
  }

  async validate(
    _accessToken: string,
    _refreshToken: string,
    profile: GithubProfile,
  ): Promise<User> {
    const email = profile.emails?.find(
      (candidate) => candidate.primary && candidate.verified,
    )?.value;

    if (!email) {
      throw new UnauthorizedException(
        'Github account has no verified primary email',
      );
    }

    return this.authService.findOrCreateOAuthUser({
      provider: 'GITHUB',
      providerAccountId: String(profile.id),
      email: email.toLowerCase(),
      emailVerified: true,
      name: profile.displayName || profile.username,
    });
  }
}
