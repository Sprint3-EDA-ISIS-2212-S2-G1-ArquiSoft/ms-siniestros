import {
  IsNotEmpty,
  IsNumberString,
  IsOptional,
  IsString,
  IsUUID,
  Matches,
} from 'class-validator';

/**
 * Solicitud de aprobacion de siniestro con datos sensibles (PII + medio de pago).
 * Estos datos se tokenizan y cifran en HashiCorp Vault ANTES de persistirse
 * o publicarse al broker de eventos (nunca llegan en claro a RDS ni a SNS/SQS).
 */
export class AprobarSiniestroDto {
  @IsUUID()
  polizaId!: string;

  @IsString()
  @IsNotEmpty()
  numeroPoliza!: string;

  @IsString()
  @IsNotEmpty()
  descripcionEvento!: string;

  @IsNumberString()
  montoIndemnizacion!: string;

  /** PII del asegurado: se guarda exclusivamente en Vault (tok_pii_*). */
  @IsString()
  @IsNotEmpty()
  nombreAsegurado!: string;

  /** PII del asegurado: se guarda exclusivamente en Vault (tok_pii_*). */
  @IsString()
  @IsNotEmpty()
  documentoAsegurado!: string;

  /** Dato financiero PCI (PAN de prueba): se guarda exclusivamente en Vault (tok_pay_*). */
  @IsString()
  @Matches(/^[\d\s-]{13,23}$/, {
    message: 'numeroTarjeta debe contener entre 13 y 19 dígitos',
  })
  numeroTarjeta!: string;

  @IsOptional()
  @IsString()
  siniestroId?: string;
}
