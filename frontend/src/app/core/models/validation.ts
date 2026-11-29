/**
 * Runtime checks of API responses. TypeScript types vanish at runtime, so every
 * answer from a fog node is checked against the shape its Pydantic model
 * guarantees before the dashboard shows it. A response that does not match is
 * reported as invalid, never displayed as if it were correct.
 */

export class ApiValidationError extends Error {
  constructor(readonly path: string, expected: string) {
    super(`${path}: expected ${expected}`);
    this.name = 'ApiValidationError';
  }
}

export type Json = Record<string, unknown>;

export function object(value: unknown, path: string): Json {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new ApiValidationError(path, 'an object');
  }
  return value as Json;
}

export function string(value: unknown, path: string): string {
  if (typeof value !== 'string') throw new ApiValidationError(path, 'a string');
  return value;
}

export function optionalString(value: unknown, path: string): string | null {
  return value === undefined || value === null ? null : string(value, path);
}

export function number(value: unknown, path: string): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) throw new ApiValidationError(path, 'a number');
  return value;
}

export function optionalNumber(value: unknown, path: string): number | null {
  return value === undefined || value === null ? null : number(value, path);
}

export function integer(value: unknown, path: string): number {
  const n = number(value, path);
  if (!Number.isInteger(n) || n < 0) throw new ApiValidationError(path, 'a non-negative integer');
  return n;
}

export function boolean(value: unknown, path: string): boolean {
  if (typeof value !== 'boolean') throw new ApiValidationError(path, 'a boolean');
  return value;
}

export function date(value: unknown, path: string): Date {
  const text = string(value, path);
  const parsed = new Date(text);
  if (Number.isNaN(parsed.getTime())) throw new ApiValidationError(path, 'an ISO date-time');
  return parsed;
}

export function optionalDate(value: unknown, path: string): Date | null {
  return value === undefined || value === null ? null : date(value, path);
}

export function oneOf<T extends string>(value: unknown, allowed: readonly T[], path: string): T {
  if (typeof value !== 'string' || !(allowed as readonly string[]).includes(value)) {
    throw new ApiValidationError(path, `one of ${allowed.join(', ')}`);
  }
  return value as T;
}

export function array<T>(value: unknown, path: string, item: (value: unknown, path: string) => T): T[] {
  if (!Array.isArray(value)) throw new ApiValidationError(path, 'an array');
  return value.map((entry, index) => item(entry, `${path}[${index}]`));
}

export function optionalArray<T>(value: unknown, path: string, item: (value: unknown, path: string) => T): T[] {
  return value === undefined || value === null ? [] : array(value, path, item);
}

/** A string-keyed map of integers, e.g. `{"events": 12}`; absent means empty. */
export function counts(value: unknown, path: string): Record<string, number> {
  if (value === undefined || value === null) return {};
  const source = object(value, path);
  const result: Record<string, number> = {};
  for (const [key, entry] of Object.entries(source)) result[key] = integer(entry, `${path}.${key}`);
  return result;
}

/** Content-hash identifiers (event, alert, round, vote): 64 lower-case hex characters. */
export function hexId(value: unknown, path: string): string {
  const text = string(value, path);
  if (!/^[0-9a-f]{64}$/.test(text)) throw new ApiValidationError(path, 'a 64-character hex identifier');
  return text;
}
