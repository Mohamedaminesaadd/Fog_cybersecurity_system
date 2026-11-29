import { HttpClient, HttpErrorResponse, HttpParams } from '@angular/common/http';
import { Injectable, inject } from '@angular/core';
import { Observable, TimeoutError, catchError, map, of, timeout } from 'rxjs';

import { AlertList, parseAlertList } from '../models/alert.model';
import { EventFilter, EventList, EventTimeline, eventFilterParams, parseEventList, parseEventTimeline } from '../models/event.model';
import {
  HealthReport,
  NodeConfig,
  NodeInfo,
  StatusReport,
  parseHealthReport,
  parseNodeList,
  parseStatusReport,
} from '../models/node.model';
import { RoundResult, parseRoundList } from '../models/vote.model';
import { ApiValidationError } from '../models/validation';
import { NodeDiscoveryService } from './node-discovery.service';

/** The outcome of one request to one node: validated data, or why there is none. */
export interface ApiResult<T> {
  ok: boolean;
  data: T | null;
  error: string | null;
  /** HTTP status, when the node answered. */
  status: number | null;
  /** Measured by the dashboard (request sent to answer received), in milliseconds. */
  latencyMs: number | null;
  fetchedAt: Date;
}

export function describeHttpError(error: HttpErrorResponse): string {
  if (error.status === 0) {
    // The browser hides the cause: node down, network unreachable, or the answer blocked by CORS.
    return 'unreachable (network error, node offline, or this origin not allowed by API_CORS_ORIGINS)';
  }
  const body = error.error as { detail?: unknown } | null;
  const detail = body && typeof body.detail === 'string' ? `: ${body.detail.slice(0, 160)}` : '';
  const hint = error.status === 403 ? ' (this browser\'s machine is not a fog node known to that node)'
    : error.status === 404 ? ' (endpoint not available on that node)' : '';
  return `HTTP ${error.status}${detail}${hint}`;
}

/**
 * Client for one fog node's API. GET requests only: the dashboard reads, it
 * never submits alerts, rounds or votes.
 */
export class NodeApiClient {
  constructor(
    readonly node: NodeConfig,
    private readonly http: HttpClient,
    private readonly timeoutMs: () => number,
    private readonly now: () => number = () => performance.now(),
  ) {}

  health(): Observable<ApiResult<HealthReport>> {
    return this.get('/health', parseHealthReport);
  }

  peers(): Observable<ApiResult<NodeInfo[]>> {
    return this.get('/nodes', parseNodeList);
  }

  status(): Observable<ApiResult<StatusReport>> {
    return this.get('/status', parseStatusReport);
  }

  alerts(limit: number, scope: 'local' | 'peer' = 'local'): Observable<ApiResult<AlertList>> {
    return this.get('/alerts', parseAlertList, { scope, limit: String(bounded(limit)) });
  }

  rounds(limit: number, alertId?: string): Observable<ApiResult<RoundResult[]>> {
    const params: Record<string, string> = { limit: String(bounded(limit)) };
    if (alertId) params['alert_id'] = alertId;
    return this.get('/rounds', parseRoundList, params);
  }

  events(filter: EventFilter): Observable<ApiResult<EventList>> {
    return this.get('/events', parseEventList, eventFilterParams(filter));
  }

  timeline(hours: number): Observable<ApiResult<EventTimeline>> {
    return this.get('/events/timeline', parseEventTimeline, { hours: String(Math.max(1, Math.min(hours, 168))) });
  }

  private get<T>(path: string, parse: (body: unknown) => T, params?: Record<string, string>): Observable<ApiResult<T>> {
    const started = this.now();
    const elapsed = () => Math.round((this.now() - started) * 10) / 10;
    return this.http.get<unknown>(this.node.baseUrl + path, {
      params: params ? new HttpParams({ fromObject: params }) : undefined,
      observe: 'response',
    }).pipe(
      timeout({ first: this.timeoutMs() }),
      map((response) => {
        try {
          return result<T>({ data: parse(response.body), status: response.status, latencyMs: elapsed() });
        } catch (error) {
          const where = error instanceof ApiValidationError ? error.message : String(error);
          return result<T>({ error: `invalid response: ${where}`, status: response.status, latencyMs: elapsed() });
        }
      }),
      catchError((error: unknown) => {
        if (error instanceof TimeoutError) return of(result<T>({ error: `timeout after ${this.timeoutMs()} ms` }));
        if (error instanceof HttpErrorResponse) {
          const notJson = error.status === 200 ? 'invalid response: not JSON' : describeHttpError(error);
          return of(result<T>({ error: notJson, status: error.status || null, latencyMs: error.status ? elapsed() : null }));
        }
        return of(result<T>({ error: `request failed: ${String(error)}` }));
      }),
    );
  }
}

function bounded(limit: number): number {
  return Math.max(1, Math.min(Math.trunc(limit) || 1, 1000));
}

function result<T>(parts: { data?: T; error?: string; status?: number | null; latencyMs?: number | null }): ApiResult<T> {
  const data = parts.data ?? null;
  return {
    ok: parts.error === undefined && data !== null,
    data,
    error: parts.error ?? null,
    status: parts.status ?? null,
    latencyMs: parts.latencyMs ?? null,
    fetchedAt: new Date(),
  };
}

/** One :class:`NodeApiClient` per configured fog node. */
@Injectable({ providedIn: 'root' })
export class NodeApiService {
  private readonly http = inject(HttpClient);
  private readonly discovery = inject(NodeDiscoveryService);
  private readonly clients = new Map<string, NodeApiClient>();

  client(node: NodeConfig): NodeApiClient {
    let client = this.clients.get(node.id);
    if (!client || client.node.baseUrl !== node.baseUrl) {
      client = new NodeApiClient(node, this.http, () => this.discovery.settings().requestTimeoutSeconds * 1000);
      this.clients.set(node.id, client);
    }
    return client;
  }
}
