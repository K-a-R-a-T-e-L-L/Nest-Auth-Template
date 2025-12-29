export type AccessPayload = { sub: number; sid: string; type: 'access', version: string };
export type RefreshPayload = { sub: number; sid: string; type: 'refresh' };