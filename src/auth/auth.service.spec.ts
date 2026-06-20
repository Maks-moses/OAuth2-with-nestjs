import { UnauthorizedException } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { JwtService } from '@nestjs/jwt';
import { Test, TestingModule } from '@nestjs/testing';
import { DatabaseService } from '../database/database.service';
import { AuthService } from './auth.service';

describe('AuthService', () => {
  let service: AuthService;
  const database = {
    oAuthState: {
      delete: jest.fn(),
    },
  };

  beforeEach(async () => {
    jest.clearAllMocks();

    const module: TestingModule = await Test.createTestingModule({
      providers: [
        AuthService,
        {
          provide: DatabaseService,
          useValue: database,
        },
        {
          provide: JwtService,
          useValue: { sign: jest.fn() },
        },
        {
          provide: ConfigService,
          useValue: {
            getOrThrow: jest.fn().mockReturnValue('test-client-id'),
          },
        },
      ],
    }).compile();

    service = module.get<AuthService>(AuthService);
  });

  it('consumes OAuth state once and returns its PKCE context', async () => {
    database.oAuthState.delete.mockResolvedValue({
      state: 'state',
      codeVerifier: 'verifier',
      nonce: 'nonce',
      provider: 'GOOGLE',
      expiresAt: new Date(Date.now() + 60_000),
    });

    await expect(service.consumeOAuthState('state', 'GOOGLE')).resolves.toEqual(
      {
        codeVerifier: 'verifier',
        nonce: 'nonce',
      },
    );
    expect(database.oAuthState.delete).toHaveBeenCalledWith({
      where: { state: 'state' },
      select: {
        codeVerifier: true,
        nonce: true,
        provider: true,
        expiresAt: true,
      },
    });
  });

  it('rejects state created for a different provider', async () => {
    database.oAuthState.delete.mockResolvedValue({
      state: 'state',
      codeVerifier: 'verifier',
      nonce: null,
      provider: 'GITHUB',
      expiresAt: new Date(Date.now() + 60_000),
    });

    await expect(
      service.consumeOAuthState('state', 'GOOGLE'),
    ).rejects.toBeInstanceOf(UnauthorizedException);
  });
});
