import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';
import { EventosModule } from '../eventos/eventos.module';
import { SeguridadModule } from '../seguridad/seguridad.module';
import { Siniestro } from './entities/siniestro.entity';
import { SiniestrosController } from './siniestros.controller';
import { SiniestrosService } from './siniestros.service';

@Module({
  imports: [
    TypeOrmModule.forFeature([Siniestro]),
    EventosModule,
    SeguridadModule,
  ],
  controllers: [SiniestrosController],
  providers: [SiniestrosService],
  exports: [SiniestrosService],
})
export class SiniestrosModule {}
