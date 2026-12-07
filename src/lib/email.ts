import type { AppBindings } from "../types";

export const DEFAULT_EMAIL_ACCOUNT = "joronimo@port4.dev";

function isValidEmailAddress(value: string): boolean {
  if (value.length === 0 || value.length > 254 || /\s/.test(value)) return false;
  const atIdx = value.indexOf("@");
  if (atIdx <= 0 || atIdx !== value.lastIndexOf("@")) return false;
  const local = value.slice(0, atIdx);
  const domain = value.slice(atIdx + 1);
  if (local.length > 64 || domain.length < 3 || domain.startsWith(".") || domain.endsWith(".")) {
    return false;
  }
  const dotIdx = domain.lastIndexOf(".");
  return dotIdx > 0 && dotIdx < domain.length - 1 && !domain.includes("..");
}

function escapeHtml(input: string): string {
  return input
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function resolveEmailFrom(env: AppBindings): string {
  const configured = env.EMAIL_FROM?.trim();
  return configured && isValidEmailAddress(configured) ? configured : DEFAULT_EMAIL_ACCOUNT;
}

export interface SendEmailInput {
  to: string | string[];
  subject: string;
  html: string;
  text: string;
  replyTo?: string;
  headers?: Record<string, string>;
}

/**
 * Sends a transactional email via the native Cloudflare Email Service `EMAIL` binding (`send_email`).
 * Never throws into callers so email delivery issues never block auth or billing webhooks.
 */
export async function sendTransactionalEmail(
  env: AppBindings,
  input: SendEmailInput
): Promise<{ ok: true; messageId: string | null } | { ok: false; error: string }> {
  const recipients = (Array.isArray(input.to) ? input.to : [input.to])
    .map((addr) => addr.trim())
    .filter((addr) => isValidEmailAddress(addr));

  if (recipients.length === 0) {
    return { ok: false, error: "invalid_recipient" };
  }

  const binding = env.EMAIL;
  if (!binding || typeof binding.send !== "function") {
    console.warn(
      JSON.stringify({
        event: "email_binding_unavailable",
        to: recipients,
        subject: input.subject
      })
    );
    return { ok: false, error: "email_binding_unavailable" };
  }

  const fromEmail = resolveEmailFrom(env);
  const replyTo =
    input.replyTo && isValidEmailAddress(input.replyTo.trim()) ? input.replyTo.trim() : fromEmail;

  try {
    const result = await binding.send({
      from: { email: fromEmail, name: "Port4" },
      to: recipients.length === 1 ? recipients[0] : recipients,
      replyTo,
      subject: input.subject,
      html: input.html,
      text: input.text,
      ...(input.headers ? { headers: input.headers } : {})
    });
    const messageId =
      result && typeof result === "object" && "messageId" in result
        ? String((result as { messageId?: unknown }).messageId ?? "") || null
        : null;
    return { ok: true, messageId };
  } catch (err) {
    const message = err instanceof Error ? err.message : "unknown_email_error";
    console.error(
      JSON.stringify({
        event: "email_send_failed",
        from: fromEmail,
        to: recipients,
        subject: input.subject,
        error: message
      })
    );
    return { ok: false, error: message };
  }
}

export async function sendWelcomeEmail(
  env: AppBindings,
  params: { to: string; login: string; appUrl?: string }
): Promise<{ ok: true; messageId: string | null } | { ok: false; error: string }> {
  const origin = (params.appUrl || env.APP_URL || "https://port4.dev").replace(/\/$/, "");
  const supportEmail = resolveEmailFrom(env);
  const safeLogin = escapeHtml(params.login);
  const safeOrigin = escapeHtml(origin);
  const safeSupport = escapeHtml(supportEmail);

  const subject = "Welcome to Port4";
  const text = [
    `Hi ${params.login},`,
    "",
    "Welcome to Port4! Your developer account is ready.",
    "",
    `Open your dashboard to create your first paid MCP endpoint: ${origin}/dashboard`,
    `Read the documentation: ${origin}/docs`,
    "",
    `Need help? Reply directly to this email (${supportEmail}).`,
    "",
    "— The Port4 Team"
  ].join("\n");

  const html = [
    `<div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; max-width: 560px; margin: 0 auto; color: #18181b; line-height: 1.6;">`,
    `  <h2 style="margin: 0 0 12px; color: #09090b;">Welcome to Port4, ${safeLogin}</h2>`,
    `  <p style="margin: 0 0 16px;">Your developer account is active. You can now wrap any REST API or MCP server with x402 &amp; Tempo MPP payments and Cloudflare Code Mode.</p>`,
    `  <p style="margin: 0 0 20px;">`,
    `    <a href="${safeOrigin}/dashboard" style="display: inline-block; background: #f6821f; color: #ffffff; text-decoration: none; font-weight: 600; padding: 10px 18px; border-radius: 8px;">Open Dashboard</a>`,
    `  </p>`,
    `  <p style="margin: 0 0 8px; font-size: 13px; color: #52525b;">Docs: <a href="${safeOrigin}/docs" style="color: #c25906;">${safeOrigin}/docs</a></p>`,
    `  <p style="margin: 0; font-size: 13px; color: #52525b;">Questions? Reply directly to <a href="mailto:${safeSupport}" style="color: #c25906;">${safeSupport}</a>.</p>`,
    `</div>`
  ].join("\n");

  return sendTransactionalEmail(env, {
    to: params.to,
    subject,
    html,
    text
  });
}

export async function sendCardConnectedEmail(
  env: AppBindings,
  params: {
    to: string;
    login?: string | null;
    plan?: string | null;
    cardBrand?: string | null;
    cardLast4?: string | null;
    appUrl?: string;
  }
): Promise<{ ok: true; messageId: string | null } | { ok: false; error: string }> {
  const origin = (params.appUrl || env.APP_URL || "https://port4.dev").replace(/\/$/, "");
  const supportEmail = resolveEmailFrom(env);
  const greeting = params.login ? `Hi ${params.login},` : "Hi,";
  const cardLabel =
    params.cardBrand && params.cardLast4
      ? `${params.cardBrand.toUpperCase()} ending in ${params.cardLast4}`
      : params.cardLast4
        ? `card ending in ${params.cardLast4}`
        : "your payment card";
  const planNote =
    params.plan === "pro"
      ? "Your Port4 Pro plan (1% platform fee, 600+ RPM, 1M daily calls) is now active."
      : "Your billing payment method is verified and ready on Port4.";

  const safeGreeting = escapeHtml(greeting);
  const safeCardLabel = escapeHtml(cardLabel);
  const safePlanNote = escapeHtml(planNote);
  const safeOrigin = escapeHtml(origin);
  const safeSupport = escapeHtml(supportEmail);

  const subject = "Card connected to your Port4 account";
  const text = [
    greeting,
    "",
    `We successfully connected ${cardLabel} to your Port4 account.`,
    planNote,
    "",
    `Manage your endpoints and billing: ${origin}/dashboard`,
    "",
    `If you did not authorize this change, reply immediately to ${supportEmail}.`,
    "",
    "— The Port4 Team"
  ].join("\n");

  const html = [
    `<div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; max-width: 560px; margin: 0 auto; color: #18181b; line-height: 1.6;">`,
    `  <h2 style="margin: 0 0 12px; color: #09090b;">Card connected successfully</h2>`,
    `  <p style="margin: 0 0 12px;">${safeGreeting}</p>`,
    `  <p style="margin: 0 0 12px;">We successfully connected <strong>${safeCardLabel}</strong> to your Port4 account.</p>`,
    `  <p style="margin: 0 0 20px;">${safePlanNote}</p>`,
    `  <p style="margin: 0 0 20px;">`,
    `    <a href="${safeOrigin}/dashboard" style="display: inline-block; background: #f6821f; color: #ffffff; text-decoration: none; font-weight: 600; padding: 10px 18px; border-radius: 8px;">View Dashboard</a>`,
    `  </p>`,
    `  <p style="margin: 0; font-size: 13px; color: #52525b;">If you did not authorize this change, reply immediately to <a href="mailto:${safeSupport}" style="color: #c25906;">${safeSupport}</a>.</p>`,
    `</div>`
  ].join("\n");

  return sendTransactionalEmail(env, {
    to: params.to,
    subject,
    html,
    text
  });
}

/**
 * Lightweight RFC 5322 plain/html body extractor (zero external dependencies).
 * Buffers raw bytes once and truncates stored body to 64 KiB for D1 safety.
 */
function extractSimpleBodyFromRawMime(rawBytes: Uint8Array): { textBody: string | null; htmlBody: string | null } {
  const MAX_LEN = 65_536;
  const rawStr = new TextDecoder("utf-8").decode(
    rawBytes.byteLength > MAX_LEN ? rawBytes.subarray(0, MAX_LEN) : rawBytes
  );
  const sepIdx = rawStr.indexOf("\r\n\r\n");
  const altSepIdx = rawStr.indexOf("\n\n");
  const splitIdx = sepIdx >= 0 ? sepIdx + 4 : altSepIdx >= 0 ? altSepIdx + 2 : -1;
  const headersPart = splitIdx > 0 ? rawStr.slice(0, splitIdx).toLowerCase() : "";
  const bodyPart = splitIdx > 0 ? rawStr.slice(splitIdx).trim() : rawStr.trim();

  if (!bodyPart) return { textBody: null, htmlBody: null };
  if (headersPart.includes("content-type: text/html")) {
    return { textBody: null, htmlBody: bodyPart };
  }
  return { textBody: bodyPart, htmlBody: null };
}

/**
 * Handles inbound Cloudflare Email Routing messages for `joronimo@port4.dev` and `info@port4.dev`.
 * Routes all `info@port4.dev` mail into the `joronimo@port4.dev` mailbox, persists in D1 `inbound_emails`,
 * and optionally forwards to a verified external destination (`EMAIL_FORWARD_TO`).
 */
export async function handleInboundEmail(
  message: ForwardableEmailMessage,
  env: AppBindings
): Promise<void> {
  const rawBuffer = await new Response(message.raw).arrayBuffer();
  const rawBytes = new Uint8Array(rawBuffer);
  const primaryMailbox = resolveEmailFrom(env).toLowerCase();
  const recipient = (message.to || primaryMailbox).trim().toLowerCase();
  const normalizedMailbox =
    recipient === "info@port4.dev" || recipient === primaryMailbox ? primaryMailbox : recipient;

  const subject = message.headers.get("subject")?.trim() || "(no subject)";
  const messageId = message.headers.get("message-id")?.trim() || null;
  const inReplyTo = message.headers.get("in-reply-to")?.trim() || null;
  const { textBody, htmlBody } = extractSimpleBodyFromRawMime(rawBytes);

  const id = `eml_${crypto.randomUUID().replace(/-/g, "").slice(0, 16)}`;
  try {
    await env.DB.prepare(
      `INSERT INTO inbound_emails (id, mailbox, sender, recipient, subject, text_body, html_body, message_id, in_reply_to, raw_size)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
      .bind(
        id,
        normalizedMailbox,
        message.from,
        recipient,
        subject,
        textBody,
        htmlBody,
        messageId,
        inReplyTo,
        message.rawSize ?? rawBytes.byteLength
      )
      .run();
  } catch (err) {
    console.error(
      JSON.stringify({
        event: "inbound_email_store_failed",
        from: message.from,
        to: recipient,
        error: err instanceof Error ? err.message : "unknown"
      })
    );
  }

  const forwardTo = env.EMAIL_FORWARD_TO?.trim();
  if (forwardTo && isValidEmailAddress(forwardTo)) {
    const forwardHeaders = new Headers();
    forwardHeaders.set("X-Port4-Mailbox", normalizedMailbox);
    forwardHeaders.set("X-Original-Recipient", recipient);
    await message.forward(forwardTo, forwardHeaders);
  }
}
