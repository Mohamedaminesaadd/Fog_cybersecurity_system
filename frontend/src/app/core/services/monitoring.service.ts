import { Injectable, computed, inject, signal } from '@angular/core';
import {
  BehaviorSubject,
  EMPTY,
  Observable,
  Subject,
  Subscription,
  combineLatest,
  exhaustMap,
  finalize,
  forkJoin,
  fromEvent,
  map,
  merge,
  of,
  share,
  startWith,
  switchMap,
  tap,
  timer,
} from 'rxjs';

import { AlertList } from '../models/alert.model';
import { EventFilter, EventList, EventTimeline } from '../models/event.model';
import { HealthReport, NodeConfig, NodeInfo, StatusReport } from '../models/node.model';
import { RoundResult } from '../models/vote.model';
import { ApiResult, NodeApiService } from './node-api.service';
import { NodeDiscoveryService } from './node-discovery.service';

/** What the dashboard knows about one node: the latest answers to each request. */
export interface NodeState {
  node: NodeConfig;
  health: ApiResult<HealthReport> | null;
  peers: ApiResult<NodeInfo[]> | null;
  status: ApiResult<StatusReport> | null;
  alerts: ApiResult<AlertList> | null;
  rounds: ApiResult<RoundResult[]> | null;
  timeline: ApiResult<EventTimeline> | null;
  /** When the node last answered GET /health (this browser session). */
  lastSuccess: Date | null;
  lastAttempt: Date | null;
  inFlight: boolean;
  /** GET /health response times measured by the dashboard, most recent last. */
  latency: { at: Date; ms: number }[];
}

export const REFRESH_CHOICES = [5, 15, 30, 60, 300] as const;
const INTERVAL_KEY = 'fogshield.refreshIntervalSeconds';
/** The timeline (an aggregate query) is refreshed every few polls only. */
export const TIMELINE_EVERY = 4;
const LATENCY_HISTORY = 30;

export function emptyState(node: NodeConfig): NodeState {
  return {
    node, health: null, peers: null, status: null, alerts: null, rounds: null, timeline: null,
    lastSuccess: null, lastAttempt: null, inFlight: false, latency: [],
  };
}

/** Whether the node answered its latest health check (data from other nodes may be missing or stale). */
export function isOnline(state: NodeState): boolean {
  return state.health?.ok === true;
}

interface PollResult {
  health: ApiResult<HealthReport>;
  peers?: ApiResult<NodeInfo[]>;
  status?: ApiResult<StatusReport>;
  alerts?: ApiResult<AlertList>;
  rounds?: ApiResult<RoundResult[]>;
  timeline?: ApiResult<EventTimeline> | null;
}

/**
 * Periodic, independent polling of every fog node (RxJS).
 *
 * - One stream per node: a slow or failing node never delays the others.
 * - ``exhaustMap``: a poll that has not finished is never overlapped; ticks
 *   that arrive meanwhile are skipped.
 * - A node that fails GET /health is not asked anything else that round.
 * - Polling pauses while the page is hidden, and restarts at once when it is
 *   shown again or the interval changes; ``stop()`` cancels requests in flight.
 */
@Injectable({ providedIn: 'root' })
export class MonitoringService {
  private readonly discovery = inject(NodeDiscoveryService);
  private readonly api = inject(NodeApiService);

  readonly intervalSeconds = signal<number>(this.initialInterval());
  private readonly stateMap = signal<Record<string, NodeState>>({});
  readonly states = computed(() => this.discovery.nodes().map((node) => this.stateMap()[node.id] ?? emptyState(node)));
  readonly onlineStates = computed(() => this.states().filter(isOnline));
  readonly lastUpdate = computed(() => {
    const times = this.states().map((s) => s.lastAttempt?.getTime() ?? 0).filter((t) => t > 0);
    return times.length ? new Date(Math.max(...times)) : null;
  });
  readonly running = signal(false);

  private readonly interval$ = new BehaviorSubject<number>(this.intervalSeconds());
  private readonly manual$ = new Subject<void>();
  private subscription: Subscription | null = null;
  private readonly polls = new Map<string, number>();

  start(): void {
    if (this.subscription) return;
    const visible$ = typeof document === 'undefined'
      ? of(true)
      : fromEvent(document, 'visibilitychange').pipe(map(() => !document.hidden), startWith(!document.hidden));
    const ticks$ = combineLatest([this.interval$, visible$]).pipe(
      switchMap(([seconds, visible]) => (visible ? timer(0, seconds * 1000) : EMPTY)),
    );
    const triggers$ = merge(ticks$, this.manual$).pipe(share());
    this.subscription = merge(
      ...this.discovery.nodes().map((node) => triggers$.pipe(exhaustMap(() => this.poll(node)))),
    ).subscribe();
    this.running.set(true);
  }

  stop(): void {
    this.subscription?.unsubscribe(); // cancels the requests in flight
    this.subscription = null;
    this.running.set(false);
  }

  /** Poll every node now (a node whose previous poll is still running is skipped). */
  refresh(): void {
    this.manual$.next();
  }

  setInterval(seconds: number): void {
    if (!(REFRESH_CHOICES as readonly number[]).includes(seconds)) return;
    this.intervalSeconds.set(seconds);
    this.interval$.next(seconds);
    try {
      localStorage.setItem(INTERVAL_KEY, String(seconds));
    } catch {
      // storage unavailable (private window): the choice lasts for this page only
    }
  }

  state(nodeId: string): NodeState | undefined {
    return this.states().find((s) => s.node.id === nodeId);
  }

  /** GET /events on each of ``nodes`` independently; each answers for itself. */
  fetchEvents(nodes: NodeConfig[], filter: EventFilter): Observable<{ node: NodeConfig; result: ApiResult<EventList> }[]> {
    if (nodes.length === 0) return of([]);
    return forkJoin(nodes.map((node) => this.api.client(node).events(filter).pipe(map((result) => ({ node, result })))));
  }

  private poll(node: NodeConfig): Observable<void> {
    const client = this.api.client(node);
    const settings = this.discovery.settings();
    const count = this.polls.get(node.id) ?? 0;
    this.polls.set(node.id, count + 1);
    const previous = this.stateMap()[node.id];
    const withTimeline = count % TIMELINE_EVERY === 0 || previous?.timeline?.ok !== true;
    this.patch(node, { inFlight: true });
    return client.health().pipe(
      switchMap((health): Observable<PollResult> => {
        if (!health.ok) return of({ health }); // offline: do not pile up more timeouts
        return forkJoin({
          health: of(health),
          peers: client.peers(),
          status: client.status(),
          alerts: client.alerts(settings.alertsLimit),
          rounds: client.rounds(settings.roundsLimit),
          timeline: withTimeline ? client.timeline(settings.timelineHours) : of(null),
        });
      }),
      tap((result) => this.apply(node, result)),
      map(() => undefined),
      finalize(() => this.patch(node, { inFlight: false })),
    );
  }

  private apply(node: NodeConfig, result: PollResult): void {
    const previous = this.stateMap()[node.id] ?? emptyState(node);
    const health = result.health;
    const latency = health.latencyMs === null
      ? previous.latency
      : [...previous.latency, { at: health.fetchedAt, ms: health.latencyMs }].slice(-LATENCY_HISTORY);
    this.stateMap.update((states) => ({
      ...states,
      [node.id]: {
        ...previous,
        health,
        peers: result.peers ?? previous.peers,
        status: result.status ?? previous.status,
        alerts: result.alerts ?? previous.alerts,
        rounds: result.rounds ?? previous.rounds,
        timeline: result.timeline ?? previous.timeline,
        lastAttempt: health.fetchedAt,
        lastSuccess: health.ok ? health.fetchedAt : previous.lastSuccess,
        latency,
      },
    }));
  }

  private patch(node: NodeConfig, changes: Partial<NodeState>): void {
    this.stateMap.update((states) => ({ ...states, [node.id]: { ...(states[node.id] ?? emptyState(node)), ...changes } }));
  }

  private initialInterval(): number {
    try {
      const saved = Number(localStorage.getItem(INTERVAL_KEY));
      if ((REFRESH_CHOICES as readonly number[]).includes(saved)) return saved;
    } catch {
      // storage unavailable
    }
    return this.discovery.settings().refreshIntervalSeconds;
  }
}
