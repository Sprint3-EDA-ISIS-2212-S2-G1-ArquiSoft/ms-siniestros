import { Module } from '@nestjs/common';
import { DlpService } from './dlp.service';
import { VaultClientService } from './vault-client.service';

@Module({
  providers: [DlpService, VaultClientService],
  exports: [DlpService, VaultClientService],
})
export class SeguridadModule {}
