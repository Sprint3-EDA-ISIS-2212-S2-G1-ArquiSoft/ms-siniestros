import {
  Injectable,
  Logger,
  ServiceUnavailableException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { createHash, randomUUID } from 'node:crypto';

export interface ResultadoTokenizacionYCifrado {
  tokenPii: string;
  tokenPago: string;
  metodoPagoEnmascarado: string;
  payloadCifrado: string;
  vaultLatencyMs: number;
}

/**
 * Cliente de HashiCorp Vault para ms-siniestros (Tácticas 2 y 3).
 *
 * Opera con una política de mínimo privilegio (`siniestros-policy`):
 *  - SOLO puede escribir tokens en KV v2 (`secret/data/pii/*`, `secret/data/pagos/*`)
 *  - SOLO puede cifrar en Transit Engine (`transit/encrypt/solventa-pagos`, AES-256-GCM)
 *  - NO tiene permiso de lectura de tokens ni de `transit/decrypt`.
 */
@Injectable()
export class VaultClientService {
  private readonly logger = new Logger(VaultClientService.name);
  private readonly vaultAddr: string;
  private readonly vaultToken: string;
  private readonly transitKey: string;
  private readonly latenciasMs: number[] = [];

  constructor(private readonly config: ConfigService) {
    this.vaultAddr = (
      this.config.get<string>('VAULT_ADDR', 'http://localhost:8200') || ''
    ).replace(/\/$/, '');
    this.vaultToken = this.config.get<string>('VAULT_TOKEN', '');
    this.transitKey = this.config.get<string>(
      'VAULT_TRANSIT_KEY',
      'solventa-pagos',
    );
  }

  /**
   * Tokeniza PII + datos de pago en Vault KV v2 y cifra el bloque sensible con
   * Vault Transit (AES-256-GCM96) en paralelo para minimizar latencia.
   */
  async tokenizarYCifrar(entrada: {
    siniestroId: string;
    nombreAsegurado: string;
    documentoAsegurado: string;
    numeroTarjeta: string;
    montoIndemnizacion: string;
  }): Promise<ResultadoTokenizacionYCifrado> {
    if (!this.vaultToken) {
      throw new ServiceUnavailableException(
        'VAULT_TOKEN no configurado en ms-siniestros',
      );
    }

    const t0 = performance.now();
    const soloDigitos = entrada.numeroTarjeta.replace(/[\s-]/g, '');
    const ultimos4 = soloDigitos.slice(-4);
    const metodoPagoEnmascarado = `****-****-****-${ultimos4}`;

    const tokenPii = `tok_pii_${randomUUID().replace(/-/g, '')}`;
    const tokenPago = `tok_pay_${randomUUID().replace(/-/g, '')}`;

    // Bloque que viaja cifrado a nivel de payload (AES-256-GCM) dentro del evento
    const bloqueSensible = {
      siniestroId: entrada.siniestroId,
      tokenPii,
      tokenPago,
      montoIndemnizacion: entrada.montoIndemnizacion,
      titularHash: createHash('sha256')
        .update(entrada.documentoAsegurado)
        .digest('hex')
        .slice(0, 16),
    };
    const plaintextB64 = Buffer.from(
      JSON.stringify(bloqueSensible),
      'utf8',
    ).toString('base64');

    // Ejecutamos las 3 operaciones en Vault en paralelo (KV PII + KV Pagos + Transit encrypt)
    const [, , encryptResp] = await Promise.all([
      this.llamarVault('POST', `/v1/secret/data/pii/${tokenPii}`, {
        data: {
          nombre: entrada.nombreAsegurado,
          documento: entrada.documentoAsegurado,
          creadoEn: new Date().toISOString(),
        },
      }),
      this.llamarVault('POST', `/v1/secret/data/pagos/${tokenPago}`, {
        data: {
          pan: soloDigitos,
          ultimos4,
          creadoEn: new Date().toISOString(),
        },
      }),
      this.llamarVault<{ data: { ciphertext: string } }>(
        'POST',
        `/v1/transit/encrypt/${this.transitKey}`,
        { plaintext: plaintextB64 },
      ),
    ]);

    const vaultLatencyMs =
      Math.round((performance.now() - t0) * 100) / 100;
    this.registrarLatencia(vaultLatencyMs);

    return {
      tokenPii,
      tokenPago,
      metodoPagoEnmascarado,
      payloadCifrado: encryptResp.data.ciphertext,
      vaultLatencyMs,
    };
  }

  private async llamarVault<T = Record<string, unknown>>(
    method: 'POST' | 'GET',
    path: string,
    body?: Record<string, unknown>,
  ): Promise<T> {
    const url = `${this.vaultAddr}${path}`;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3000);
    try {
      const res = await fetch(url, {
        method,
        headers: {
          'X-Vault-Token': this.vaultToken,
          'Content-Type': 'application/json',
        },
        body: body ? JSON.stringify(body) : undefined,
        signal: controller.signal,
      });
      if (!res.ok) {
        const texto = await res.text().catch(() => '');
        this.logger.error(
          `Error Vault ${method} ${path} -> HTTP ${res.status}: ${texto}`,
        );
        throw new ServiceUnavailableException(
          `Vault rechazó la operación (${res.status})`,
        );
      }
      return (await res.json()) as T;
    } catch (err) {
      if (err instanceof ServiceUnavailableException) throw err;
      this.logger.error(`Fallo de conexión con Vault (${path}): ${String(err)}`);
      throw new ServiceUnavailableException(
        'Servicio de bóveda (Vault) no disponible',
      );
    } finally {
      clearTimeout(timer);
    }
  }

  private registrarLatencia(ms: number): void {
    this.latenciasMs.push(ms);
    if (this.latenciasMs.length > 5000) {
      this.latenciasMs.shift();
    }
  }

  obtenerMetricasLatencia() {
    if (this.latenciasMs.length === 0) {
      return { muestras: 0, p50Ms: 0, p95Ms: 0, p99Ms: 0, maxMs: 0 };
    }
    const ordenadas = [...this.latenciasMs].sort((a, b) => a - b);
    const pct = (p: number) => {
      const idx = Math.min(
        ordenadas.length - 1,
        Math.ceil((p / 100) * ordenadas.length) - 1,
      );
      return ordenadas[Math.max(0, idx)];
    };
    return {
      muestras: ordenadas.length,
      p50Ms: pct(50),
      p95Ms: pct(95),
      p99Ms: pct(99),
      maxMs: ordenadas[ordenadas.length - 1],
    };
  }
}
