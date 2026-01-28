import { Request, Response, NextFunction, RequestHandler } from 'express';

export type BindingMode = 'asn' | 'ip' | 'both';
export type ViolationAction = 'destroy' | 'deny';
export type ASNProvider = 'ipapi' | 'ipinfo';

export interface SessionKeys {
  asn?: string;
  ip?: string;
  bindingCreatedAt?: string;
}

export interface ASNLookupConfig {
  provider?: ASNProvider;
  apiKey?: string | null;
  cache?: boolean;
  cacheTTL?: number;
  cacheMaxSize?: number;
}

export interface Logger {
  info: (...args: any[]) => void;
  warn: (...args: any[]) => void;
  error: (...args: any[]) => void;
}

export interface ViolationDetails {
  currentIP: string;
  boundIP: string | null;
  currentASN: number | string | null;
  boundASN: number | string | null;
  mode: BindingMode;
  violationType?: 'ip' | 'asn';
}

export interface SessionBindingConfig {
  mode?: BindingMode;
  sessionKeys?: SessionKeys;
  excludePaths?: (string | RegExp)[];
  shouldEnforce?: (req: Request) => boolean;
  violationAction?: ViolationAction;
  onViolation?: (
    req: Request,
    res: Response,
    next: NextFunction,
    details: ViolationDetails
  ) => void;
  logger?: Logger;
  asnLookup?: ASNLookupConfig;
  ipHeaders?: string[];
  trustProxy?: boolean;
}

export interface SessionBindingInfo {
  ip: string;
  asn: number | string | null;
  createdAt: number;
}

export interface ASNInfo {
  asn: number | string | null;
  asnOrg?: string | null;
  isp?: string | null;
}

declare module 'express-session' {
  interface SessionData {
    __session_bound_asn?: number | string;
    __session_bound_ip?: string;
    __session_binding_created_at?: number;
  }
}

declare module 'express-serve-static-core' {
  interface Request {
    sessionBinding?: SessionBindingInfo;
  }
}

/**
 * Creates the main session binding middleware
 */
export function createSessionBindingMiddleware(
  config?: SessionBindingConfig
): RequestHandler;

/**
 * Helper middleware that only applies binding to admin users
 */
export function bindAdminSessions(config?: SessionBindingConfig): RequestHandler;

/**
 * Manually bind a session (useful for binding at login time)
 */
export function bindSession(
  req: Request,
  config?: SessionBindingConfig
): Promise<boolean>;

/**
 * Clear session binding data
 */
export function clearBinding(req: Request, config?: SessionBindingConfig): void;

/**
 * Extract client IP from request using configured headers
 */
export function getClientIP(req: Request, config?: SessionBindingConfig): string | null;

/**
 * Simple LRU Cache for ASN lookups
 */
export class LRUCache<T = any> {
  constructor(maxSize?: number, ttl?: number);
  get(key: string): T | null;
  set(key: string, value: T): void;
  clear(): void;
}
