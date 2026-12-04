import { Column, Entity, Index, PrimaryGeneratedColumn } from 'typeorm';
import { EstadoSiniestro } from '../enums/estado-siniestro.enum';

/**
 * Siniestro reportado sobre una poliza.
 *
 * La relacion @ManyToOne hacia Poliza que existia en el monolito se elimino:
 * Poliza vive en el microservicio emision. En su lugar quedan dos columnas:
 *
 * - polizaId: la llave foranea, con el mismo nombre de columna del monolito
 *   ("polizaId"), pero ya sin la restriccion FK hacia polizas(id).
 * - numeroPoliza: dato desnormalizado desde la poliza. Permite responder
 *   GET /siniestros/poliza/:numeroPoliza sin JOIN y sin llamar a emision,
 *   que es justo lo que el monolito hacia con relations: { poliza: true }.
 */
@Entity('siniestros')
export class Siniestro {
  @PrimaryGeneratedColumn('uuid')
  id!: string;

  @Column()
  descripcionEvento!: string;

  /** numeric(12,2): viaja como string para no perder precision. */
  @Column({ type: 'numeric', precision: 12, scale: 2 })
  montoReclamado!: string;

  @Column({ type: 'enum', enum: EstadoSiniestro })
  estado!: EstadoSiniestro;

  /** Id de la poliza amparada. El dato completo lo tiene emision. */
  @Column({ type: 'uuid' })
  polizaId!: string;

  /** Numero de poliza desnormalizado: es el criterio de busqueda del contrato. */
  @Index('IDX_siniestros_numeroPoliza')
  @Column()
  numeroPoliza!: string;

  /** Token opaco de PII en Vault (0 datos personales en claro en BD). */
  @Column({ name: 'token_pii', type: 'varchar', length: 80, nullable: true })
  tokenPii!: string | null;

  /** Token opaco del medio de pago PCI en Vault (0 PAN en claro en BD). */
  @Column({ name: 'token_pago', type: 'varchar', length: 80, nullable: true })
  tokenPago!: string | null;

  /** Solo los ultimos 4 digitos enmascarados permitidos por PCI-DSS. */
  @Column({
    name: 'metodo_pago_enmascarado',
    type: 'varchar',
    length: 32,
    nullable: true,
  })
  metodoPagoEnmascarado!: string | null;

  /** Id del evento siniestros.SiniestroAprobado publicado a SNS. */
  @Column({ name: 'event_id', type: 'uuid', nullable: true })
  eventId!: string | null;

  /** Correlation ID propagado de extremo a extremo. */
  @Column({
    name: 'correlation_id',
    type: 'varchar',
    length: 64,
    nullable: true,
  })
  correlationId!: string | null;

  @Column({ name: 'aprobado_en', type: 'timestamptz', nullable: true })
  aprobadoEn!: Date | null;
}
