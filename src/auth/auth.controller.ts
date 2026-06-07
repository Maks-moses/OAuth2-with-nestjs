/* eslint-disable @typescript-eslint/no-unsafe-assignment */
import { Controller, Get, Query, Res } from '@nestjs/common';
import express from 'express';
import { AuthService } from './auth.service';
import { generateCodeVerifier, generateState } from './utils/pkce.util';

@Controller('auth')
export class AuthController {
  constructor(private authService: AuthService) {}

  @Get('google')
  async googleAuth(@Res() res: express.Response) {
    const generateStateResult = generateState();
    const generateCodeResult = generateCodeVerifier();

    await this.authService.saveOAuthState({
      state: generateStateResult,
      codeVerifier: generateCodeResult,
      provider: 'GOOGLE',
    });

    const authUrl = this.authService.getGoogleAuthURL(
      generateStateResult,
      generateCodeResult,
    );
    res.redirect(authUrl.toString());
  }

  @Get('google/callback')
  async googleAuthCallback(
    @Query('code') code: string,
    @Query('state') state: string,
    @Res() res: express.Response,
  ) {
    const token = await this.authService.handleGoogleCallback(code, state);

    res.json({ accessToken: token });
  }

  @Get('github')
  async githubAuth(@Res() res: express.Response) {
    const state = generateState();

    await this.authService.saveOAuthState({
      state,
      provider: 'GITHUB',
    });

    const authUrl = this.authService.getGithubAuthURL(state);
    res.redirect(authUrl.toString());
  }

  @Get('github/callback')
  async githubAuthCallback(
    @Query('code') code: string,
    @Query('state') state: string,
    @Res() res: express.Response,
  ) {
    const token = await this.authService.handleGithubCallback(code, state);
    res.json({ accessToken: token });
  }
}
