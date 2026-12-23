import type { ErrorBody } from "./types";

export class ApiError extends Error {
  constructor(readonly status: number, readonly body: ErrorBody) {
    super(body.code);
  }
}

type LostSession = () => void;
let onLostSession: LostSession = () => {};
export function onUnauthorized(fn: LostSession) {
  onLostSession = fn;
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`/api/v1${path}`, {
      method,
      headers: body === undefined ? {} : { "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError(0, { code: "server_unreachable" });
  }
  const data = await res.json().catch(() => null);
  if (!res.ok) {
    const error = (data?.error ?? { code: "server_unreachable" }) as ErrorBody;
    if (error.code === "login_required") onLostSession();
    throw new ApiError(res.status, error);
  }
  return data as T;
}

export const api = {
  get: <T>(path: string) => request<T>("GET", path),
  post: <T = unknown>(path: string, body: unknown = {}) => request<T>("POST", path, body),
  put: <T = unknown>(path: string, body: unknown) => request<T>("PUT", path, body),
};

export function bodyOf(e: unknown): ErrorBody {
  return e instanceof ApiError ? e.body : { code: "internal", params: { id: String(e) } };
}
