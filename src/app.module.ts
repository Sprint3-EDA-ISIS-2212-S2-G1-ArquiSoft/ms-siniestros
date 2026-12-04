import { Module } from '@nestjs/common';
import { ConfigModule, ConfigService } from '@nestjs/config';
import { TypeOrmModule } from '@nestjs/typeorm';
import { HealthModule } from './health/health.module';
import { SiniestrosModule } from './siniestros/siniestros.module';

@Module({
  imports: [
    ConfigModule.forRoot({
      isGlobal: true,
      envFilePath: '.env',
    }),
    TypeOrmModule.forRootAsync({
      imports: [ConfigModule],
      inject: [ConfigService],
      useFactory: (config: ConfigService) => {
        const host = config.get<string>('DB_HOST', 'localhost');
        const useSsl =
          config.get<string>('DB_SSL') === 'true' ||
          host.includes('.rds.amazonaws.com');
        return {
          type: 'postgres',
          host,
          port: config.get<number>('DB_PORT', 5432),
          username: config.get<string>('DB_USER', 'siniestros'),
          password: config.get<string>('DB_PASSWORD', 'siniestros'),
          database: config.get<string>('DB_NAME', 'siniestros'),
          autoLoadEntities: true,
          synchronize: config.get<string>('DB_SYNCHRONIZE', 'true') !== 'false',
          logging: config.get<string>('DB_LOGGING') === 'true',
          ssl: useSsl ? { rejectUnauthorized: false } : false,
        };
      },
    }),
    SiniestrosModule,
    HealthModule,
  ],
})
export class AppModule {}
