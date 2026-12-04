import { Module } from '@nestjs/common';
import { SeguridadModule } from '../seguridad/seguridad.module';
import { PublicadorEventosService } from './publicador-eventos.service';

@Module({
  imports: [SeguridadModule],
  providers: [PublicadorEventosService],
  exports: [PublicadorEventosService],
})
export class EventosModule {}
