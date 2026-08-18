// Beast-System-3-SIK3/src/sik3-attestation.ts

export interface AttestationPacket {
  id: string;
  identityId: string;
  action: string;
  authorized: boolean;
  signature: string;
  timestamp: string;
  metadata: Record<string, unknown>;
}

export interface IdentityRecord {
  id: string;
  publicKey: string;
  roles: string[];
  revoked: boolean;
}

export class SIK3AttestationEngine {
  constructor(private identities: Map<string, IdentityRecord>) {}

  public attest(
    identityId: string,
    action: string,
    metadata: Record<string, unknown> = {}
  ): AttestationPacket {
    const record = this.identities.get(identityId);

    if (!record || record.revoked) {
      return this.packet(identityId, action, false, metadata, "invalid");
    }

    const authorized = this.isAuthorized(record, action);
    const signature = this.sign(record, action);

    return this.packet(identityId, action, authorized, metadata, signature);
  }

  private isAuthorized(record: IdentityRecord, action: string): boolean {
    if (record.revoked) return false;
    if (record.roles.includes("ADMIN")) return true;
    return record.roles.some((role) => action.startsWith(role));
  }

  private sign(record: IdentityRecord, action: string): string {
    return `sig_${record.id}_${action}_${Date.now()}`;
  }

  private packet(
    identityId: string,
    action: string,
    authorized: boolean,
    metadata: Record<string, unknown>,
    signature: string
  ): AttestationPacket {
    return {
      id: `attestation_${Date.now()}`,
      identityId,
      action,
      authorized,
      signature,
      timestamp: new Date().toISOString(),
      metadata,
    };
  }
}

export function createSIK3AttestationEngine(
  identities: IdentityRecord[]
): SIK3AttestationEngine {
  return new SIK3AttestationEngine(new Map(identities.map((i) => [i.id, i])));
}
