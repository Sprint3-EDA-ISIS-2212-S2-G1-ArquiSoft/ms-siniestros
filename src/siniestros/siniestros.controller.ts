import {
  Body,
  Controller,
  Get,
  Headers,
  HttpCode,
  HttpStatus,
  Param,
  Post,
} from '@nestjs/common';
import { AprobarSiniestroDto } from './dtos/aprobar-siniestro.dto';
import { Siniestro } from './entities/siniestro.entity';
import {
  RespuestaAprobacionSiniestro,
  SiniestrosService,
} from './siniestros.service';

@Controller('siniestros')
export class SiniestrosController {
  constructor(private readonly siniestrosService: SiniestrosService) {}

  /**
   * Flujo de negocio EDA: aprueba un siniestro, tokeniza/cifra PII y datos de
   * pago en HashiCorp Vault, valida filtro DLP y publica siniestros.SiniestroAprobado.
   */
  @Post('aprobar')
  @HttpCode(HttpStatus.CREATED)
  aprobarSiniestro(
    @Body() dto: AprobarSiniestroDto,
    @Headers('x-socio-id') socioId?: string,
    @Headers('x-correlation-id') correlationId?: string,
  ): Promise<RespuestaAprobacionSiniestro> {
    return this.siniestrosService.aprobarSiniestro(
      dto,
      socioId?.trim() || 'system:ms-siniestros',
      correlationId,
    );
  }

  /**
   * Prueba controlada de la compuerta DLP (Prueba 3 del experimento): intenta
   * enviar un payload al publicador SNS para validar que el 100% de fugas
   * PII/PAN/CVV en texto plano se bloquean antes de tocar el broker.
   */
  @Post('dlp/probar-publicacion')
  @HttpCode(HttpStatus.ACCEPTED)
  probarPublicacionDlp(
    @Body() payload: Record<string, unknown>,
    @Headers('x-socio-id') socioId?: string,
    @Headers('x-correlation-id') correlationId?: string,
  ): Promise<{ publicado: boolean; snsMessageId: string }> {
    return this.siniestrosService.probarPublicacionDlp(
      payload,
      socioId?.trim() || 'system:dlp-test',
      correlationId,
    );
  }

  /** Métricas de Vault (p50/p95/p99 ms) y bloqueos DLP. */
  @Get('metricas')
  obtenerMetricas() {
    return this.siniestrosService.obtenerMetricas();
  }

  /** Contrato que consume ms-distribucion. */
  @Get('poliza/:numeroPoliza')
  consultarPorPoliza(
    @Param('numeroPoliza') numeroPoliza: string,
  ): Promise<Siniestro[]> {
    return this.siniestrosService.consultarPorPoliza(numeroPoliza);
  }

  /** Sin ParseUUIDPipe a proposito: el 404 lo decide el servicio. */
  @Get(':id')
  getSiniestro(@Param('id') id: string): Promise<Siniestro> {
    return this.siniestrosService.getSiniestro(id);
  }
}
