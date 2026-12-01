import type { PairingDevice } from "@/pairing/offer";
import type { PendingEnvelope, SignedDecision, SignedFillDecision, SignedSessionDecision, SignedTransferDecision } from "@/protocol/types";

/** The relay answered, and the answer was no. Unlike a dropped connection, this means it did not take the message. */
export class RelayRefused extends Error {
  constructor(readonly status: number) {
    super(`relay answered ${status}`);
  }
}

/** The phone's side of the relay API (services/relay/README.md). */
export class RelayClient {
  constructor(
    private readonly baseUrl: string,
    private readonly mailbox: string,
    private readonly deviceToken: string,
  ) {}

  private async call(method: string, path: string, body?: unknown): Promise<Response> {
    const response = await fetch(`${this.baseUrl.replace(/\/$/, "")}/v1/mailboxes/${this.mailbox}${path}`, {
      method,
      headers: { Authorization: `Bearer ${this.deviceToken}`, "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    if (!response.ok) throw new RelayRefused(response.status);
    return response;
  }

  async sendPairing(message: PairingDevice & { proof: string }): Promise<void> {
    await this.call("POST", "/pairing", message);
  }

  async setPushTarget(provider: "expo" | "ntfy" | "none", target: string): Promise<void> {
    await this.call("PUT", "/push-target", { provider, target });
  }

  async pending(): Promise<PendingEnvelope[]> {
    const response = await this.call("GET", "/requests");
    return ((await response.json()) as { requests: PendingEnvelope[] }).requests;
  }

  async decide(requestId: string, signed: SignedDecision | SignedTransferDecision | SignedFillDecision | SignedSessionDecision): Promise<void> {
    await this.call("POST", `/requests/${encodeURIComponent(requestId)}/decision`, { envelope: signed });
  }
}
