import nodemailer from 'nodemailer';
import type { FastifyBaseLogger } from 'fastify';
import type { Config } from './config.js';

export interface Mail { to: string; subject: string; text: string }
export interface Mailer { send(m: Mail): Promise<void> }

export class MemoryMailer implements Mailer {
  readonly outbox: Mail[] = [];
  async send(m: Mail): Promise<void> { this.outbox.push(m); }
  last(to: string): Mail | undefined { return [...this.outbox].reverse().find((m) => m.to === to); }
}

/** DEV ONLY: prints the message (including links with tokens) to the log. Refused in production by config validation. */
class LogMailer implements Mailer {
  constructor(private log: FastifyBaseLogger) {}
  async send(m: Mail): Promise<void> {
    this.log.warn({ devMail: { to: m.to, subject: m.subject }, body: m.text }, 'DEV MAIL (log transport; not for production)');
  }
}

class SmtpMailer implements Mailer {
  private t;
  constructor(url: string, private from: string) { this.t = nodemailer.createTransport(url); }
  async send(m: Mail): Promise<void> { await this.t.sendMail({ from: this.from, to: m.to, subject: m.subject, text: m.text }); }
}

export function createMailer(cfg: Config, log: FastifyBaseLogger): Mailer {
  if (cfg.mailTransport === 'memory') return new MemoryMailer();
  if (cfg.mailTransport === 'log') {
    if (cfg.env === 'production') throw new Error('log mail transport is not allowed in production');
    return new LogMailer(log);
  }
  return new SmtpMailer(cfg.smtpUrl!, cfg.mailFrom);
}
