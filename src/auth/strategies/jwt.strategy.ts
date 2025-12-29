import { Injectable, UnauthorizedException } from '@nestjs/common';
import { PassportStrategy } from '@nestjs/passport';
import { Strategy, ExtractJwt } from 'passport-jwt';
import { Repository } from 'typeorm';
import { Session } from '../entities/session.entity';
import { InjectRepository } from '@nestjs/typeorm';
import { ConfigService } from '@nestjs/config';
import { AccessPayload } from '../types/auth.types';

@Injectable()
export class JwtStrategy extends PassportStrategy(Strategy) {
  constructor(
    cfg: ConfigService,
    @InjectRepository(Session)
    private readonly sessions: Repository<Session>,
  ) {
    super({
      jwtFromRequest: ExtractJwt.fromAuthHeaderAsBearerToken(),
      secretOrKey: cfg.get<string>('JWT_ACCESS_SECRET') ?? 'access_secret_dev',
      ignoreExpiration: false,
    });
  }

  async validate(payload: AccessPayload) {
    if (payload.type !== 'access')
      throw new UnauthorizedException('Invalid type token');

    const session = await this.sessions.findOne({
      where: { userId: payload.sub, id: payload.sid },
    });

    if (!session) throw new UnauthorizedException('Session not found');
    if (session.revokedAt) throw new UnauthorizedException('Session revoked');
    if (session.expiresAt.getTime() < Date.now())
      throw new UnauthorizedException('Session expired');
    if (session.versionAccess !== payload.version)
      throw new UnauthorizedException('Token revoked - new token issued');

    return { userId: payload.sub, sessionId: payload.sid };
  }
}
