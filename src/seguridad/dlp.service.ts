import { Injectable, Logger, UnprocessableEntityException } from '@nestjs/common';

export interface HallazgoDlp {
  regla: string;
  campo: string;
  motivo: string;
}

const CLAVES_PII_PROHIBIDAS = new Set([
  'documento',
  'cedula',
  'numerodocumento',
  'documentoasegurado',
  'nombre',
  'nombrecompleto',
  'nombreasegurado',
  'correo',
  'email',
  'telefono',
]);

const CLAVES_PAGO_PROHIBIDAS = new Set([
  'pan',
  'numerotarjeta',
  'tarjeta',
  'cardnumber',
  'cuentabancaria',
  'iban',
  'cvv',
  'cvc',
  'codigoseguridad',
  'securitycode',
]);

const REGEX_UUID =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const REGEX_ISO_DATE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/;

/**
 * Táctica 4 (Detectar / Resistir · DLP — Data Loss Prevention):
 * Inspecciona todo evento antes de publicarlo a SNS para garantizar que
 * nunca salgan datos PII ni financieros (PAN validado por Luhn, CVV o
 * documentos en claro) hacia el broker de eventos.
 */
@Injectable()
export class DlpService {
  private readonly logger = new Logger(DlpService.name);
  private totalInspeccionados = 0;
  private totalBloqueados = 0;
  private bloqueosPorRegla: Record<string, number> = {};

  /**
   * Valida recursivamente un objeto/sobre antes de publicarlo.
   * Si encuentra cualquier hallazgo de PII/PAN en claro, lanza 422 y evita
   * que el evento toque SNS.
   */
  validarSinFugas(payload: unknown, correlationId?: string): void {
    this.totalInspeccionados++;
    const hallazgos = this.escanear(payload, '$');

    if (hallazgos.length > 0) {
      this.totalBloqueados++;
      for (const h of hallazgos) {
        this.bloqueosPorRegla[h.regla] =
          (this.bloqueosPorRegla[h.regla] ?? 0) + 1;
      }
      // Nunca loguear el valor sensible detectado, solo la regla y la ruta.
      this.logger.warn(
        JSON.stringify({
          evento: 'dlp_fuga_bloqueada',
          correlationId: correlationId ?? 'n/a',
          cantidadHallazgos: hallazgos.length,
          reglas: hallazgos.map((h) => `${h.regla}@${h.campo}`),
        }),
      );
      throw new UnprocessableEntityException({
        error: 'DLP_VIOLATION',
        message:
          'Publicación bloqueada por filtro DLP: se detectaron datos PII/PCI en texto plano',
        hallazgos,
      });
    }
  }

  escanear(valor: unknown, ruta: string): HallazgoDlp[] {
    const hallazgos: HallazgoDlp[] = [];
    if (valor === null || valor === undefined) return hallazgos;

    if (typeof valor === 'string') {
      // Ignorar valores ya tokenizados, cifrados por Vault Transit, UUIDs o timestamps ISO
      if (
        valor.startsWith('tok_pii_') ||
        valor.startsWith('tok_pay_') ||
        valor.startsWith('vault:v') ||
        REGEX_UUID.test(valor) ||
        REGEX_ISO_DATE.test(valor)
      ) {
        return hallazgos;
      }
      // 1) Detectar posibles PAN (13-19 dígitos, con o sin guiones/espacios) + Luhn
      const candidatos =
        valor.match(/(?<![a-zA-Z0-9])\d(?:[\s-]?\d){12,18}(?![a-zA-Z0-9])/g) ??
        [];
      for (const cand of candidatos) {
        const soloDigitos = cand.replace(/[\s-]/g, '');
        if (
          soloDigitos.length >= 13 &&
          soloDigitos.length <= 19 &&
          this.cumpleLuhn(soloDigitos)
        ) {
          hallazgos.push({
            regla: 'PCI_PAN_LUHN',
            campo: ruta,
            motivo: 'Número de tarjeta (PAN válido por algoritmo de Luhn) en claro',
          });
          break;
        }
      }
      return hallazgos;
    }

    if (Array.isArray(valor)) {
      valor.forEach((item, idx) => {
        hallazgos.push(...this.escanear(item, `${ruta}[${idx}]`));
      });
      return hallazgos;
    }

    if (typeof valor === 'object') {
      for (const [k, v] of Object.entries(valor as Record<string, unknown>)) {
        const claveNorm = k.toLowerCase().replace(/[^a-z0-9]/g, '');
        const subRuta = `${ruta}.${k}`;

        if (CLAVES_PAGO_PROHIBIDAS.has(claveNorm) && this.esValorNoVacioEnClaro(v)) {
          const esCvv =
            claveNorm === 'cvv' ||
            claveNorm === 'cvc' ||
            claveNorm === 'codigoseguridad' ||
            claveNorm === 'securitycode';
          hallazgos.push({
            regla: esCvv ? 'PCI_CVV_EN_CLARO' : 'PCI_DATO_PAGO_EN_CLARO',
            campo: subRuta,
            motivo: esCvv
              ? 'Código de seguridad CVV/CVC prohibido por PCI-DSS en eventos'
              : `Campo financiero sensible "${k}" sin tokenizar`,
          });
        } else if (
          CLAVES_PII_PROHIBIDAS.has(claveNorm) &&
          this.esValorNoVacioEnClaro(v)
        ) {
          hallazgos.push({
            regla: 'PII_EN_CLARO',
            campo: subRuta,
            motivo: `Campo PII "${k}" en texto plano; debe viajar como token opaco`,
          });
        }

        hallazgos.push(...this.escanear(v, subRuta));
      }
    }

    return hallazgos;
  }

  /** Algoritmo de Luhn (ISO/IEC 7812) para validar números de tarjeta (PAN). */
  cumpleLuhn(digitos: string): boolean {
    if (!/^\d{13,19}$/.test(digitos)) return false;
    // Evitar falsos positivos triviales como "0000000000000000"
    if (/^0+$/.test(digitos)) return false;
    let suma = 0;
    let alternar = false;
    for (let i = digitos.length - 1; i >= 0; i--) {
      let n = Number(digitos[i]);
      if (alternar) {
        n *= 2;
        if (n > 9) n -= 9;
      }
      suma += n;
      alternar = !alternar;
    }
    return suma % 10 === 0;
  }

  private esValorNoVacioEnClaro(v: unknown): boolean {
    if (v === null || v === undefined) return false;
    if (typeof v === 'number') return true;
    if (typeof v === 'string') {
      const s = v.trim();
      if (!s) return false;
      if (
        s.startsWith('tok_pii_') ||
        s.startsWith('tok_pay_') ||
        s.startsWith('vault:v')
      ) {
        return false;
      }
      return true;
    }
    return false;
  }

  obtenerMetricas() {
    return {
      totalInspeccionados: this.totalInspeccionados,
      totalBloqueados: this.totalBloqueados,
      bloqueosPorRegla: { ...this.bloqueosPorRegla },
    };
  }
}
