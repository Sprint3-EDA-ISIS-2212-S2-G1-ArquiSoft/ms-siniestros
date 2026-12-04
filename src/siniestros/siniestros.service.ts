import { Injectable, Logger, NotFoundException } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { InjectRepository } from '@nestjs/typeorm';
import { isUUID } from 'class-validator';
import { randomUUID } from 'node:crypto';
import { Repository } from 'typeorm';
import { PublicadorEventosService } from '../eventos/publicador-eventos.service';
import { crearSobre } from '../eventos/sobre';
import { DlpService } from '../seguridad/dlp.service';
import { VaultClientService } from '../seguridad/vault-client.service';
import { AprobarSiniestroDto } from './dtos/aprobar-siniestro.dto';
import { Siniestro } from './entities/siniestro.entity';
import { EstadoSiniestro } from './enums/estado-siniestro.enum';
import {
  SiniestroAprobadoData,
  TIPO_SINIESTRO_APROBADO,
} from './eventos-siniestros';

export interface RespuestaAprobacionSiniestro {
  siniestroId: string;
  estado: EstadoSiniestro;
  numeroPoliza: string;
  montoIndemnizacion: string;
  tokenPii: string;
  tokenPago: string;
  metodoPagoEnmascarado: string;
  eventId: string;
  correlationId: string;
  snsMessageId: string;
  vaultLatencyMs: number;
  aprobadoEn: string;
}

@Injectable()
export class SiniestrosService {
  private readonly logger = new Logger(SiniestrosService.name);
  private readonly topicArn?: string;
  private totalAprobados = 0;

  constructor(
    @InjectRepository(Siniestro)
    private readonly siniestroRepository: Repository<Siniestro>,
    private readonly vault: VaultClientService,
    private readonly publicador: PublicadorEventosService,
    private readonly dlp: DlpService,
    config: ConfigService,
  ) {
    this.topicArn = config.get<string>('SNS_TOPIC_SINIESTRO_APROBADO_ARN');
  }

  /**
   * Siniestros de una poliza (contrato Sprint 2).
   */
  async consultarPorPoliza(numeroPoliza: string): Promise<Siniestro[]> {
    const siniestros = await this.siniestroRepository.find({
      where: { numeroPoliza },
    });
    if (siniestros.length === 0) {
      throw new NotFoundException(
        `No se encontraron siniestros para la póliza ${numeroPoliza}`,
      );
    }
    return siniestros;
  }

  async getSiniestro(idSiniestro: string): Promise<Siniestro> {
    if (!isUUID(idSiniestro)) {
      throw new NotFoundException(
        `Siniestro con id ${idSiniestro} no encontrado`,
      );
    }
    const siniestro = await this.siniestroRepository.findOne({
      where: { id: idSiniestro },
    });
    if (!siniestro) {
      throw new NotFoundException(
        `Siniestro con id ${idSiniestro} no encontrado`,
      );
    }
    return siniestro;
  }

  /**
   * Flujo de negocio EDA (ASR Seguridad · Datos personales y financieros):
   *  1) Tokeniza PII + PAN en HashiCorp Vault y cifra el bloque sensible con
   *     Vault Transit (AES-256-GCM).
   *  2) Persiste el siniestro en PostgreSQL guardando SOLO tokens opacos.
   *  3) Construye el evento ECST siniestros.SiniestroAprobado, pasa el filtro
   *     DLP y publica a SNS (fan-out hacia ms-terceros y ms-auditoria).
   */
  async aprobarSiniestro(
    dto: AprobarSiniestroDto,
    actor: string,
    correlationId?: string,
  ): Promise<RespuestaAprobacionSiniestro> {
    const siniestroId =
      dto.siniestroId && isUUID(dto.siniestroId)
        ? dto.siniestroId
        : randomUUID();
    const corrId = correlationId?.trim() || randomUUID();
    const eventId = randomUUID();
    const ahora = new Date();

    // 1) Tokenizacion + cifrado AES-256-GCM en Vault (politica siniestros-policy)
    const protegido = await this.vault.tokenizarYCifrar({
      siniestroId,
      nombreAsegurado: dto.nombreAsegurado,
      documentoAsegurado: dto.documentoAsegurado,
      numeroTarjeta: dto.numeroTarjeta,
      montoIndemnizacion: dto.montoIndemnizacion,
    });

    // 2) Persistir en BD Siniestros SIN ningun dato PII/PAN en claro
    const siniestro = this.siniestroRepository.create({
      id: siniestroId,
      descripcionEvento: dto.descripcionEvento,
      montoReclamado: dto.montoIndemnizacion,
      estado: EstadoSiniestro.APROBADO,
      polizaId: dto.polizaId,
      numeroPoliza: dto.numeroPoliza,
      tokenPii: protegido.tokenPii,
      tokenPago: protegido.tokenPago,
      metodoPagoEnmascarado: protegido.metodoPagoEnmascarado,
      eventId,
      correlationId: corrId,
      aprobadoEn: ahora,
    });
    await this.siniestroRepository.save(siniestro);

    // 3) Construir sobre ECST tokenizado + cifrado y publicar en SNS (con compuerta DLP)
    const data: SiniestroAprobadoData = {
      siniestroId,
      polizaId: dto.polizaId,
      numeroPoliza: dto.numeroPoliza,
      montoIndemnizacion: dto.montoIndemnizacion,
      descripcionEvento: dto.descripcionEvento,
      tokenPii: protegido.tokenPii,
      tokenPago: protegido.tokenPago,
      metodoPagoEnmascarado: protegido.metodoPagoEnmascarado,
      payloadCifrado: protegido.payloadCifrado,
      aprobadoEn: ahora.toISOString(),
    };

    const sobre = crearSobre<SiniestroAprobadoData>({
      eventId,
      type: TIPO_SINIESTRO_APROBADO,
      producer: 'ms-siniestros',
      actor,
      correlationId: corrId,
      occurredAt: ahora,
      data,
    });

    const snsMessageId = await this.publicador.publicar(this.topicArn, sobre);
    this.totalAprobados++;

    // Log estructurado SIN PII ni PAN
    this.logger.log(
      JSON.stringify({
        evento: 'siniestro_aprobado_publicado',
        siniestroId,
        eventId,
        correlationId: corrId,
        tokenPii: protegido.tokenPii,
        tokenPago: protegido.tokenPago,
        metodoPagoEnmascarado: protegido.metodoPagoEnmascarado,
        vaultLatencyMs: protegido.vaultLatencyMs,
        snsMessageId,
      }),
    );

    return {
      siniestroId,
      estado: EstadoSiniestro.APROBADO,
      numeroPoliza: dto.numeroPoliza,
      montoIndemnizacion: dto.montoIndemnizacion,
      tokenPii: protegido.tokenPii,
      tokenPago: protegido.tokenPago,
      metodoPagoEnmascarado: protegido.metodoPagoEnmascarado,
      eventId,
      correlationId: corrId,
      snsMessageId,
      vaultLatencyMs: protegido.vaultLatencyMs,
      aprobadoEn: ahora.toISOString(),
    };
  }

  /**
   * Endpoint controlado para Prueba 3 del experimento (inyeccion de fuga DLP):
   * intenta publicar un payload arbitrario directamente por el PublicadorEventosService
   * para demostrar que la compuerta DLP bloquea el 100% de intentos con PII/PAN
   * en texto plano ANTES de que toquen SNS.
   */
  async probarPublicacionDlp(
    payloadCrudo: Record<string, unknown>,
    actor: string,
    correlationId?: string,
  ): Promise<{ publicado: boolean; snsMessageId: string }> {
    const sobre = crearSobre({
      type: TIPO_SINIESTRO_APROBADO,
      producer: 'ms-siniestros',
      actor,
      correlationId,
      data: payloadCrudo,
    });
    const snsMessageId = await this.publicador.publicar(this.topicArn, sobre);
    return { publicado: true, snsMessageId };
  }

  obtenerMetricas() {
    return {
      totalAprobados: this.totalAprobados,
      totalEventosPublicadosSns: this.publicador.obtenerTotalPublicados(),
      vault: this.vault.obtenerMetricasLatencia(),
      dlp: this.dlp.obtenerMetricas(),
    };
  }
}
