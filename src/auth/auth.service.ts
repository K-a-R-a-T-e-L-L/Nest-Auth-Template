import { Injectable, UnauthorizedException } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { JwtService } from '@nestjs/jwt';
import { InjectRepository } from '@nestjs/typeorm';
import { UserService } from 'src/user/user.service';
import { Session } from './entities/session.entity';
import * as crypto from 'crypto';
import * as bcrypt from 'bcrypt';
import { Repository } from 'typeorm';
import { RegisterDto } from './dto/register.dto';
import { LoginDto } from './dto/login.dto';
import { AccessPayload, RefreshPayload } from './types/auth.types';

@Injectable()
export class AuthService {
  constructor(
    private readonly users: UserService,
    private readonly jwt: JwtService,
    private readonly cfg: ConfigService,
    @InjectRepository(Session)
    private readonly sessions: Repository<Session>,
  ) {}

  private accessSecret() {
    return this.cfg.get<string>('JWT_ACCESS_SECRET') ?? 'access_secret_dev';
  }

  private refreshSecret() {
    return this.cfg.get<string>('JWT_REFRESH_SECRET') ?? 'refresh_secret_dev';
  }

  private accessTtl() {
    return this.cfg.get<string>('ACCESS_TTL') ?? '15m';
  }

  private refreshTtl() {
    return this.cfg.get<string>('REFRESH_TTL') ?? '7d';
  }

  private refreshHashSecret() {
    return (
      this.cfg.get<string>('REFRESH_HASH_SECRET') ?? 'refresh_hash_secret_dev'
    );
  }

  private hashRefreshToken(token: string) {
    const secret = this.refreshHashSecret();
    return crypto.createHmac('sha256', secret).update(token).digest('hex');
  }

  private async signAccessToken(
    userId: number,
    sessionId: string,
    versionToken: string,
  ) {
    const payload: AccessPayload = {
      sub: userId,
      sid: sessionId,
      type: 'access' as const,
      version: versionToken,
    };

    return this.jwt.signAsync<AccessPayload>(payload, {
      secret: this.accessSecret(),
      expiresIn: this.accessTtl() as any,
    });
  }

  private getNewVersion() {
    return crypto.randomUUID();
  }

  private async signRefreshToken(userId: number, sessionId: string) {
    const payload: RefreshPayload = {
      sub: userId,
      sid: sessionId,
      type: 'refresh',
    };

    return this.jwt.signAsync<RefreshPayload>(payload, {
      secret: this.refreshSecret(),
      expiresIn: this.refreshTtl() as any,
    });
  }

  async register(dto: RegisterDto) {
    const { name, login, password } = dto;

    const user = await this.users.createUser(name, login, password);

    return { id: user.id, name: user.name, login: user.login };
  }

  async login(dto: LoginDto, meta?: { ip?: string; userAgent?: string }) {
    const { login, password } = dto;

    const user = await this.users.findByLogin(login);
    if (!user) throw new UnauthorizedException('Invalid credentials');

    const match = await bcrypt.compare(password, user.passwordHash);
    if (!match) throw new UnauthorizedException('Invalid credentials');

    const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000);

    const versionAccess = this.getNewVersion();

    const session = await this.sessions.save(
      this.sessions.create({
        userId: user.id,
        refreshHash: 'tmp',
        versionAccess: versionAccess,
        expiresAt,
        ip: meta?.ip,
        userAgent: meta?.userAgent,
      }),
    );

    const [access_token, refresh_token] = await Promise.all([
      this.signAccessToken(user.id, session.id, versionAccess),
      this.signRefreshToken(user.id, session.id),
    ]);

    session.refreshHash = this.hashRefreshToken(refresh_token);
    this.sessions.save(session);

    return { refresh_token, access_token };
  }

  async refresh(refreshToken: string | undefined) {
    if (!refreshToken) throw new UnauthorizedException('No refresh token');

    return this.sessions.manager.transaction(
      async (transactionalEntityManager) => {
        let payload: RefreshPayload;

        try {
          payload = await this.jwt.verifyAsync(refreshToken, {
            secret: this.refreshSecret(),
          });
        } catch (error) {
          throw new UnauthorizedException('Invalid refresh token');
        }

        if (payload.type !== 'refresh')
          throw new UnauthorizedException('Invalid token type');

        const session = await transactionalEntityManager.findOne(Session, {
          where: { id: payload.sid, userId: payload.sub },
          lock: { mode: 'pessimistic_write' },
        });

        if (!session) throw new UnauthorizedException('Session not found');
        if (session.revokedAt)
          throw new UnauthorizedException('Session revoked');
        if (session.expiresAt.getTime() < Date.now())
          throw new UnauthorizedException('Session expired');

        const hashIncomingRefresh = this.hashRefreshToken(refreshToken);

        if (hashIncomingRefresh !== session.refreshHash) {
          session.revokedAt = new Date();
          await transactionalEntityManager.save(session);
          throw new UnauthorizedException('Refresh reuse detected');
        }

        const versionAccess = this.getNewVersion();

        const [access_token, refresh_token] = await Promise.all([
          this.signAccessToken(payload.sub, payload.sid, versionAccess),
          this.signRefreshToken(payload.sub, payload.sid),
        ]);

        session.refreshHash = this.hashRefreshToken(refresh_token);
        session.versionAccess = versionAccess;
        await transactionalEntityManager.save(session);

        return { refresh_token, access_token };
      },
    );
  }

  async logout(userId: number, sessionId: string) {
    const session = await this.sessions.findOne({
      where: { userId, id: sessionId },
    });

    if (!session) throw new UnauthorizedException('Session not found');

    session.revokedAt = new Date();
    session.versionAccess = this.getNewVersion();
    this.sessions.save(session);
  }
}
