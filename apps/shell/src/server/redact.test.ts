import { expect, test } from "bun:test";
import { redactStream } from "./redact.ts";

test("redacts a credential split across streamed chunks", async () => {
  const secret = crypto.randomUUID();
  const encoder = new TextEncoder();
  const input = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(encoder.encode(`prefix ${secret.slice(0, 8)}`));
      controller.enqueue(encoder.encode(`${secret.slice(8)} suffix`));
      controller.close();
    },
  });
  const text = await new Response(redactStream(input, [secret])).text();
  expect(text).toBe("prefix [redacted] suffix");
});

test("redacts the password inside a URL secret, across a chunk boundary", async () => {
  const password = ["k3d", "-", "u", "r", "l", "-", "p", "w"].join("");
  const encoded = encodeURIComponent(password);
  const url = `postgres://user:${encoded}@127.0.0.1:5432/db`;
  const encoder = new TextEncoder();
  const cut = Math.floor(encoded.length / 2);
  const input = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(encoder.encode(`prefix ${encoded.slice(0, cut)}`));
      controller.enqueue(encoder.encode(`${encoded.slice(cut)} suffix`));
      controller.close();
    },
  });
  const text = await new Response(redactStream(input, [url])).text();
  expect(text).toBe("prefix [redacted] suffix");
});

test("redacts the base64 form of a secret", async () => {
  const secret = ["k3d", "-", "b", "6", "4", "-", "s", "e", "c"].join("");
  const base64 = Buffer.from(secret, "utf8").toString("base64");
  const encoder = new TextEncoder();
  const input = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(encoder.encode(`prefix ${base64.slice(0, 6)}`));
      controller.enqueue(encoder.encode(`${base64.slice(6)} suffix`));
      controller.close();
    },
  });
  const text = await new Response(redactStream(input, [secret])).text();
  expect(text).toBe("prefix [redacted] suffix");
});
