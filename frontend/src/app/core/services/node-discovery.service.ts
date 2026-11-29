import { HttpClient } from '@angular/common/http';
import { Injectable, inject, signal } from '@angular/core';
import { catchError, firstValueFrom, of, timeout } from 'rxjs';

import { environment } from '../../../environments/environment';
import { NodeConfig } from '../models/node.model';

/** Settings of the dashboard itself (not secrets: everything here is visible in the browser). */
export interface DashboardSettings {
  refreshIntervalSeconds: number;
  requestTimeoutSeconds: number;
  alertsLimit: number;
  roundsLimit: number;
  eventsLimit: number;
  timelineHours: number;
}

interface RawNode {
  id: unknown;
  host: unknown;
  port: unknown;
}

const NODE_ID = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;

/**
 * Whether ``host`` is an IP address of a private, WireGuard-style or loopback
 * network. Node APIs are plain HTTP inside WireGuard and refuse requests that
 * do not address them by IP (Host check), so names and public addresses are refused.
 */
export function isPrivateAddress(host: string): boolean {
  const v4 = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (v4) {
    const [a, b] = v4.slice(1, 3).map(Number);
    if (v4.slice(1).some((part) => Number(part) > 255)) return false;
    return a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
  }
  const v6 = host.toLowerCase();
  return v6 === '::1' || /^f[cd][0-9a-f]{2}:[0-9a-f:]*$/.test(v6);
}

export function nodeConfig(raw: RawNode, index: number): NodeConfig {
  const where = `node ${index + 1}`;
  if (typeof raw.id !== 'string' || !NODE_ID.test(raw.id)) throw new Error(`${where}: invalid id`);
  if (typeof raw.host !== 'string' || !isPrivateAddress(raw.host)) {
    throw new Error(`${where} (${raw.id}): host must be a private IP address`);
  }
  if (typeof raw.port !== 'number' || !Number.isInteger(raw.port) || raw.port < 1 || raw.port > 65535) {
    throw new Error(`${where} (${raw.id}): invalid port`);
  }
  const host = raw.host.includes(':') ? `[${raw.host}]` : raw.host;
  return { id: raw.id, host: raw.host, port: raw.port, baseUrl: `http://${host}:${raw.port}` };
}

export function parseNodeList(raw: unknown): NodeConfig[] {
  if (!Array.isArray(raw) || raw.length === 0) throw new Error('"nodes" must be a non-empty list');
  const nodes = raw.map((entry, index) => nodeConfig((entry ?? {}) as RawNode, index));
  if (new Set(nodes.map((n) => n.id)).size !== nodes.length) throw new Error('a node id is listed twice');
  return nodes;
}

/**
 * Which fog nodes to monitor. The list is static configuration (FogShield has
 * no discovery protocol): the environment defaults, optionally replaced at
 * startup by ``fogshield.config.json`` served next to the application.
 */
@Injectable({ providedIn: 'root' })
export class NodeDiscoveryService {
  private readonly http = inject(HttpClient);

  readonly nodes = signal<NodeConfig[]>(parseNodeList(environment.nodes));
  readonly settings = signal<DashboardSettings>({
    refreshIntervalSeconds: environment.refreshIntervalSeconds,
    requestTimeoutSeconds: environment.requestTimeoutSeconds,
    alertsLimit: environment.alertsLimit,
    roundsLimit: environment.roundsLimit,
    eventsLimit: environment.eventsLimit,
    timelineHours: environment.timelineHours,
  });
  /** Where the node list came from, and why the runtime file was not used, if it was not. */
  readonly source = signal<'defaults' | 'file'>('defaults');
  readonly configError = signal<string | null>(null);

  /** Load ``fogshield.config.json`` if it exists; keep the defaults otherwise. */
  async load(): Promise<void> {
    const raw = await firstValueFrom(
      this.http.get<unknown>(environment.configUrl).pipe(timeout(3000), catchError(() => of(null))),
    );
    if (raw === null) return; // no runtime file: defaults
    try {
      const config = raw as { nodes?: unknown; refreshIntervalSeconds?: unknown; requestTimeoutSeconds?: unknown };
      this.nodes.set(parseNodeList(config.nodes));
      const refresh = config.refreshIntervalSeconds;
      const requestTimeout = config.requestTimeoutSeconds;
      this.settings.update((s) => ({
        ...s,
        refreshIntervalSeconds: typeof refresh === 'number' && refresh >= 2 && refresh <= 3600 ? refresh : s.refreshIntervalSeconds,
        requestTimeoutSeconds: typeof requestTimeout === 'number' && requestTimeout > 0 && requestTimeout <= 60
          ? requestTimeout : s.requestTimeoutSeconds,
      }));
      this.source.set('file');
    } catch (error) {
      this.configError.set(`${environment.configUrl} ignored: ${(error as Error).message}`);
    }
  }

  find(nodeId: string): NodeConfig | undefined {
    return this.nodes().find((node) => node.id === nodeId);
  }
}
