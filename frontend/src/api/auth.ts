import { apiRequest, InvalidPayloadError, isRecord, isString, isTimestamp } from "./client.ts";

export const ROLES = ["viewer", "analyst", "admin"] as const;
export type Role = (typeof ROLES)[number];

export interface Session {
  token: string;
  expiresAt: string;
  username: string;
  role: Role;
}

export function parseLogin(payload: unknown): Session {
  if (
    !isRecord(payload) ||
    !isString(payload.token) ||
    payload.token.length < 20 ||
    !isTimestamp(payload.expires_at) ||
    !isRecord(payload.user) ||
    !isString(payload.user.username) ||
    !(ROLES as readonly unknown[]).includes(payload.user.role)
  ) {
    throw new InvalidPayloadError("a login response");
  }
  return {
    token: payload.token,
    expiresAt: payload.expires_at,
    username: payload.user.username,
    role: payload.user.role as Role,
  };
}

export async function login(username: string, password: string): Promise<Session> {
  return parseLogin(
    await apiRequest("/api/auth/login", { method: "POST", body: { username, password } })
  );
}

export async function logout(token: string): Promise<void> {
  await apiRequest("/api/auth/logout", { method: "POST", token });
}

/** Analysts and admins may triage alerts and handle incidents. */
export function canTriage(session: Session): boolean {
  return session.role === "analyst" || session.role === "admin";
}
