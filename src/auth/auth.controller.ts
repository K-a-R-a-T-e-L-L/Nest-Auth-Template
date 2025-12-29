import {
  Body,
  Controller,
  Get,
  Post,
  Req,
  Res,
  UseGuards,
} from '@nestjs/common';
import { AuthService } from './auth.service';
import { RegisterDto } from './dto/register.dto';
import { LoginDto } from './dto/login.dto';
import type { Request, Response } from 'express';
import { ConfigService } from '@nestjs/config';
import { JwtAuthGuard } from './guards/jwt-auth.guard';
import {
  ApiBody,
  ApiCreatedResponse,
  ApiOkResponse,
  ApiOperation,
} from '@nestjs/swagger';

@Controller('auth')
export class AuthController {
  constructor(
    private readonly authService: AuthService,
    private readonly cfg: ConfigService,
  ) {}

  //
  @Post('register')
  @ApiOperation({
    summary: 'Регистрация нового пользователя',
  })
  @ApiBody({
    type: RegisterDto,
    description: 'Данные для регистрации нового пользователя',
    examples: {
      minimal: {
        summary: 'Минимальные данные',
        value: {
          name: 'Иван Петров',
          login: 'ivan.petro12v@gmail.com',
          password: 'SecurePass123',
        },
      },
    },
  })
  @ApiCreatedResponse({
    description: 'Пользователь успешно зарегистрирован',
    schema: {
      example: {
        id: 1,
        name: 'Иван Петров',
        login: 'ivan.petro12v@gmail.com',
      },
    },
  })
  register(@Body() dto: RegisterDto) {
    return this.authService.register(dto);
  }

  //
  @Post('login')
  @ApiOperation({
    summary: 'Вход в аккаунт',
  })
  @ApiBody({
    type: RegisterDto,
    description: 'Данные для входа в аккаунт',
    examples: {
      minimal: {
        summary: 'Минимальные данные',
        value: {
          login: 'ivan.petro12v@gmail.com',
          password: 'SecurePass123',
        },
      },
    },
  })
  @ApiOkResponse({
    description: 'Вы успешно вошли в систему',
    schema: {
      example: {
        access_token: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOj',
      },
    },
  })
  async login(
    @Body() dto: LoginDto,
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ) {
    const { refresh_token, access_token } = await this.authService.login(dto, {
      ip: req.ip,
      userAgent: req.headers['user-agent'],
    });

    res.cookie('refresh_token', refresh_token, {
      httpOnly: true,
      secure: this.cfg.get<boolean>('COOKIE_SECURE') ?? true,
      sameSite:
        this.cfg.get<'lax' | 'none' | 'strict'>('COOKIE_SUMSITE') ?? 'lax',
      path: '/auth/refresh',
      maxAge: 7 * 24 * 60 * 60 * 1000,
    });

    return { access_token };
  }

  //
  @Post('refresh')
  @ApiOperation({
    summary: 'Обновление пары токенов',
  })
  @ApiBody({
    type: RegisterDto,
    description: 'Данные для обновления',
    examples: {
      minimal: {
        summary: 'Минимальные данные',
        value: {
          access_token: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOj',
        },
      },
    },
  })
  @ApiCreatedResponse({
    description: 'Токены успешно обновлены',
    schema: {
      example: {
        access_token: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOj',
      },
    },
  })
  async refresh(
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ) {
    const token = req.cookies?.['refresh_token'];

    const { refresh_token, access_token } =
      await this.authService.refresh(token);

    res.cookie('refresh_token', refresh_token, {
      httpOnly: true,
      secure: this.cfg.get<boolean>('COOKIE_SECURE') ?? true,
      sameSite:
        this.cfg.get<'lax' | 'none' | 'strict'>('COOKIE_SUMSITE') ?? 'lax',
      path: '/auth/refresh',
      maxAge: 7 * 24 * 60 * 60 * 1000,
    });

    return { access_token };
  }

  //
  @UseGuards(JwtAuthGuard)
  @Get('me')
  @ApiOperation({
    summary: 'Защищенный тестовый маршрут',
  })
  @ApiOkResponse({
    description: 'Данные успешно получены',
    schema: {
      example: {
        userId: 1,
        sessionId: '9f566b10-4f40-4c6c-a7d3-69270ce5d6e9',
      },
    },
  })
  me(@Req() req: any) {
    return req.user;
  }

  //
  @UseGuards(JwtAuthGuard)
  @Post('logout')
  @ApiOperation({
    summary: 'Выход из аккаунта',
  })
  @ApiOkResponse({
    description: 'Вы вышли из акка',
    schema: {
      example: {
        success: true,
      },
    },
  })
  async logout(@Req() req: any, @Res({ passthrough: true }) res: Response) {
    await this.authService.logout(req.user.userId, req.user.sessionId);

    res.clearCookie('refresh_token', { path: '/auth/refresh' });

    return { success: true };
  }
}
