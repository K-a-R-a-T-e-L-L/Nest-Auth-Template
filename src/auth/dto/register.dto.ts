import { ApiProperty } from '@nestjs/swagger';
import {
  IsEmail,
  IsNotEmpty,
  IsString,
  MaxLength,
  MinLength,
} from 'class-validator';

export class RegisterDto {
  @ApiProperty({
    example: 'Иван',
    description: 'Имя пользователя',
    minLength: 2,
    maxLength: 255,
    required: true,
  })
  @IsString({ message: 'Name must be a string' })
  @MaxLength(255, { message: 'Name must be no more than 255 characters long' })
  @MinLength(1, { message: 'Name must be at least 1 character long' })
  @IsNotEmpty({ message: 'Name must be no null' })
  name: string;

  @ApiProperty({
    example: 'email123@gmail.com',
    description: 'Email пользователя',
    maxLength: 255,
    format: 'email',
    uniqueItems: true,
    required: true,
  })
  @IsString({ message: 'Login must be a string' })
  @MaxLength(255, { message: 'Login must be no more than 255 characters long' })
  @IsEmail({}, { message: 'Incorrect email format' })
  @IsNotEmpty({ message: 'Login must be no null' })
  login: string;

  @ApiProperty({
    example: '32r3nf3i349',
    description: 'Пароль пользователя',
    minLength: 8,
    required: true,
    format: 'password',
  })
  @IsString({ message: 'Password must be a string' })
  @IsNotEmpty({ message: 'Password must be no null' })
  @MinLength(8, { message: 'Password must be at least 8 characters long' })
  password: string;
}
