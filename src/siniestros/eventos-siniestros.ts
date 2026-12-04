export const TIPO_SINIESTRO_APROBADO = 'siniestros.SiniestroAprobado';

/**
 * Contrato ECST tokenizado + cifrado (infra-eda/contracts/events/catalogo-eventos.md).
 *
 * Garantias de seguridad (ASR Charlie · Datos personales y financieros):
 *  - 0 bytes de PII (nombre/documento) ni PAN/CVV en texto plano.
 *  - tokenPii y tokenPago son referencias opacas custodiadas en HashiCorp Vault.
 *  - payloadCifrado es ciphertext AES-256-GCM96 ("vault:v1:...") producido por
 *    Vault Transit; solo ms-terceros tiene politica para descifrar/detokenizar.
 */
export interface SiniestroAprobadoData {
  siniestroId: string;
  polizaId: string;
  numeroPoliza: string;
  montoIndemnizacion: string;
  descripcionEvento: string;
  tokenPii: string;
  tokenPago: string;
  metodoPagoEnmascarado: string;
  payloadCifrado: string;
  aprobadoEn: string;
}
