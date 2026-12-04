import { PublishCommand, SNSClient } from '@aws-sdk/client-sns';
import { Injectable, Logger, OnModuleDestroy } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { DlpService } from '../seguridad/dlp.service';
import { configAws } from './aws-config';
import { Sobre } from './sobre';

/**
 * Publica sobres en un topic SNS aplicando SIEMPRE el filtro DLP antes de
 * transmitir el evento hacia el broker.
 */
@Injectable()
export class PublicadorEventosService implements OnModuleDestroy {
  private readonly logger = new Logger(PublicadorEventosService.name);
  private readonly sns: SNSClient;
  private totalPublicados = 0;

  constructor(
    config: ConfigService,
    private readonly dlp: DlpService,
  ) {
    this.sns = new SNSClient({ ...configAws(config), maxAttempts: 3 });
  }

  async publicar<T>(
    topicArn: string | undefined,
    sobre: Sobre<T>,
  ): Promise<string> {
    // Compuerta DLP obligatoria antes de salir al broker (Táctica 4)
    this.dlp.validarSinFugas(sobre, sobre.correlationId);

    if (!topicArn) {
      throw new Error(`Falta el ARN del topic para ${sobre.type}`);
    }

    const respuesta = await this.sns.send(
      new PublishCommand({
        TopicArn: topicArn,
        Message: JSON.stringify(sobre),
        MessageAttributes: {
          type: { DataType: 'String', StringValue: sobre.type },
          correlationId: {
            DataType: 'String',
            StringValue: sobre.correlationId,
          },
        },
      }),
    );

    this.totalPublicados++;
    this.logger.debug(
      `${sobre.type} ${sobre.eventId} publicado (${respuesta.MessageId})`,
    );
    return respuesta.MessageId ?? '';
  }

  obtenerTotalPublicados(): number {
    return this.totalPublicados;
  }

  onModuleDestroy(): void {
    this.sns.destroy();
  }
}
