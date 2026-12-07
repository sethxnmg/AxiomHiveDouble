import {
  DemonId,
  Message,
  MessageId,
  DemonStatus,
} from "./types";

type Handler = (message: Message) => void | Promise<void>;

export class MessageBus {
  private subscribers: Map<DemonId, Set<Handler>> = new Map();
  private broadcastHandlers: Set<Handler> = new Set();
  private pending: Map<MessageId, Message> = new Map();
  private deadLetter: Message[] = [];
  private acked: Set<MessageId> = new Set();
  private maxRetries = 3;

  subscribe(demonId: DemonId, handler: Handler): void {
    if (!this.subscribers.has(demonId)) {
      this.subscribers.set(demonId, new Set());
    }
    this.subscribers.get(demonId)!.add(handler);
  }

  subscribeBroadcast(handler: Handler): void {
    this.broadcastHandlers.add(handler);
  }

  unsubscribe(demonId: DemonId, handler: Handler): void {
    this.subscribers.get(demonId)?.delete(handler);
  }

  unsubscribeBroadcast(handler: Handler): void {
    this.broadcastHandlers.delete(handler);
  }

  async publish(message: Message): Promise<void> {
    this.pending.set(message.id, message);
    const targets =
      message.to === "broadcast"
        ? [...this.broadcastHandlers]
        : [...(this.subscribers.get(message.to) ?? [])];

    if (targets.length === 0) {
      if (message.retryCount < this.maxRetries) {
        message.retryCount += 1;
      } else {
        this.deadLetter.push(message);
        this.pending.delete(message.id);
      }
      return;
    }

    await Promise.all(
      targets.map(async (handler) => {
        try {
          await handler(message);
          this.acknowledge(message.id);
        } catch {
          if (message.retryCount < this.maxRetries) {
            message.retryCount += 1;
          } else {
            this.deadLetter.push(message);
            this.pending.delete(message.id);
          }
        }
      })
    );
  }

  acknowledge(messageId: MessageId): void {
    this.acked.add(messageId);
    this.pending.delete(messageId);
  }

  isAcknowledged(messageId: MessageId): boolean {
    return this.acked.has(messageId);
  }

  getDeadLetter(): Message[] {
    return [...this.deadLetter];
  }

  getPendingCount(): number {
    return this.pending.size;
  }

  setMaxRetries(n: number): void {
    this.maxRetries = n;
  }

  getSubscriberCount(demonId: DemonId): number {
    return this.subscribers.get(demonId)?.size ?? 0;
  }
}
