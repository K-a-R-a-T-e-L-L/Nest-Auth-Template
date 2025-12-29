import { ConflictException, Injectable } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { User } from './entities/user.entity';
import { Repository } from 'typeorm';
import * as bcrypt from 'bcrypt';

@Injectable()
export class UserService {
  constructor(
    @InjectRepository(User)
    private readonly users: Repository<User>,
  ) {}

  async createUser(name: string, login: string, password: string) {
    const exists = await this.users.findOne({ where: { login } });
    if (exists) throw new ConflictException('Login already exists');

    const passwordHash = await bcrypt.hash(password, 10);

    const user = this.users.create({ name, login, passwordHash });

    return this.users.save(user);
  }

  async findByLogin(login: string) {
    return this.users.findOne({
      where: { login },
      select: ['id', 'name', 'login', 'passwordHash'],
    });
  }
}
