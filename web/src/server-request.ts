// Sends a request to this server and turns every way in which it can fail into an error with a name.

import { HttpError, NoAnswerError } from "./failure-messages.js";

export async function serverRequest<T>(
  path: string,
  init: RequestInit,
  token: string | null
): Promise<T> {
  const headers = new Headers(init.headers);
  headers.set("Content-Type", init.body instanceof Blob ? "application/octet-stream" : "application/json");
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  const resp = await fetch(path, { ...init, headers }).catch(() => {
    throw new NoAnswerError();
  });
  if (!resp.ok) {
    const body = await resp.text().catch(() => "");
    throw new HttpError(resp.status, body);
  }
  // The parser's own error repeats part of the answer, which can hold a token.
  return (await resp.json().catch(() => {
    throw new NoAnswerError("the answer could not be read");
  })) as T;
}
