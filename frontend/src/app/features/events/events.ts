import { Component, DestroyRef, computed, effect, inject, signal, viewChild } from '@angular/core';
import { DatePipe } from '@angular/common';
import { FormBuilder, ReactiveFormsModule, ValidatorFn } from '@angular/forms';
import { MatButtonToggleModule } from '@angular/material/button-toggle';
import { MatInputModule } from '@angular/material/input';
import { MatPaginator, MatPaginatorModule } from '@angular/material/paginator';
import { MatSelectModule } from '@angular/material/select';
import { MatSort, MatSortModule } from '@angular/material/sort';
import { MatTableDataSource, MatTableModule } from '@angular/material/table';
import { Subscription } from 'rxjs';

import { EVENT_SOURCES, EventFilter, SecurityEvent } from '../../core/models/event.model';
import { NodeConfig } from '../../core/models/node.model';
import { MonitoringService, isOnline } from '../../core/services/monitoring.service';
import { NodeDiscoveryService } from '../../core/services/node-discovery.service';
import { IconComponent } from '../../shared/components/icon';
import { PageHeaderComponent } from '../../shared/components/page-header';
import { SeverityBadgeComponent } from '../../shared/components/severity-badge';
import { SkeletonComponent } from '../../shared/components/skeleton';
import { StatePanelComponent } from '../../shared/components/state-panel';
import { NaPipe, ShortIdPipe } from '../../shared/pipes/na.pipe';

export const TIME_RANGES = [
  { label: 'Last 15 minutes', minutes: 15 },
  { label: 'Last hour', minutes: 60 },
  { label: 'Last 24 hours', minutes: 1440 },
  { label: 'Last 7 days', minutes: 10_080 },
  { label: 'Any time', minutes: null },
] as const;

const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
const IPV6 = /^[0-9a-fA-F:]+$/;

export function isIpAddress(value: string): boolean {
  const text = value.trim();
  return IPV4.test(text) || (text.includes(':') && IPV6.test(text) && text.length <= 39);
}

const ipValidator: ValidatorFn = (control) =>
  !control.value || isIpAddress(String(control.value)) ? null : { ip: true };

export interface NodeFailure {
  nodeId: string;
  error: string;
}

/** Events shown per step of the timeline ("Show more"). */
export const TIMELINE_BATCH = 50;

export interface EventDay {
  key: string;
  day: Date;
  events: SecurityEvent[];
}

/** Consecutive events of the same local day, in the given (newest first) order. */
export function groupByDay(events: SecurityEvent[]): EventDay[] {
  const days: EventDay[] = [];
  for (const event of events) {
    const key = event.timestamp.toDateString();
    const last = days.at(-1);
    if (last?.key === key) last.events.push(event);
    else days.push({ key, day: event.timestamp, events: [event] });
  }
  return days;
}

/** Merge per-node answers into one list, newest first, without duplicates. */
export function mergeEvents(current: SecurityEvent[], incoming: SecurityEvent[]): SecurityEvent[] {
  const byId = new Map(current.map((event) => [event.eventId, event]));
  for (const event of incoming) byId.set(event.eventId, event);
  return [...byId.values()].sort((a, b) => b.timestamp.getTime() - a.timestamp.getTime());
}

@Component({
  selector: 'app-events',
  imports: [DatePipe, ReactiveFormsModule, MatButtonToggleModule, MatInputModule, MatPaginatorModule, MatSelectModule,
            MatSortModule, MatTableModule, IconComponent, PageHeaderComponent, SeverityBadgeComponent,
            SkeletonComponent, StatePanelComponent, NaPipe, ShortIdPipe],
  templateUrl: './events.html',
  styleUrl: './events.scss',
})
export class EventsPage {
  private readonly monitoring = inject(MonitoringService);
  private readonly discovery = inject(NodeDiscoveryService);
  private readonly destroyRef = inject(DestroyRef);
  protected readonly sources = EVENT_SOURCES;
  protected readonly ranges = TIME_RANGES;
  protected readonly nodes = this.discovery.nodes;
  protected readonly columns = ['eventId', 'nodeId', 'timestamp', 'source', 'eventType', 'sourceIp', 'destinationIp',
                                'protocol', 'severity'];

  protected readonly form = inject(FormBuilder).nonNullable.group({
    nodes: [this.discovery.nodes().map((n) => n.id)],
    source: [''],
    eventType: [''],
    protocol: [''],
    sourceIp: ['', ipValidator],
    destinationIp: ['', ipValidator],
    range: [2],
  });

  protected readonly loading = signal(false);
  protected readonly loaded = signal(false);
  protected readonly events = signal<SecurityEvent[]>([]);
  protected readonly failures = signal<NodeFailure[]>([]);
  protected readonly skipped = signal<string[]>([]);
  protected readonly fetchedAt = signal<Date | null>(null);
  /** Nodes that returned a full page: older events may exist there. */
  private readonly truncated = signal<Map<string, Date>>(new Map());
  protected readonly canLoadOlder = computed(() => this.truncated().size > 0);
  protected readonly pageLimit = computed(() => this.discovery.settings().eventsLimit);
  /** Timeline (chronological, grouped by day) or sortable table. */
  protected readonly view = signal<'timeline' | 'table'>('timeline');
  protected readonly shown = signal(TIMELINE_BATCH);
  protected readonly days = computed(() => groupByDay(this.events().slice(0, this.shown())));
  protected readonly nextBatch = computed(() => Math.min(TIMELINE_BATCH, this.events().length - this.shown()));
  protected readonly dataSource = new MatTableDataSource<SecurityEvent>([]);
  private readonly paginator = viewChild(MatPaginator);
  private readonly sort = viewChild(MatSort);
  private request: Subscription | null = null;
  private activeFilter: EventFilter | null = null;

  constructor() {
    effect(() => {
      this.dataSource.data = this.events();
      const paginator = this.paginator();
      const sort = this.sort();
      if (paginator) this.dataSource.paginator = paginator;
      if (sort) this.dataSource.sort = sort;
    });
    this.destroyRef.onDestroy(() => this.request?.unsubscribe());
    this.search();
  }

  /** The filter the form describes, or null if it is invalid. */
  buildFilter(now: Date = new Date()): EventFilter | null {
    if (this.form.invalid) return null;
    const value = this.form.getRawValue();
    const minutes = TIME_RANGES[value.range]?.minutes ?? null;
    return {
      source: value.source ? (value.source as EventFilter['source']) : null,
      eventType: value.eventType.trim() || null,
      protocol: value.protocol.trim().toLowerCase() || null,
      sourceIp: value.sourceIp.trim() || null,
      destinationIp: value.destinationIp.trim() || null,
      since: minutes === null ? null : new Date(now.getTime() - minutes * 60_000),
      until: null,
      limit: this.discovery.settings().eventsLimit,
    };
  }

  search(): void {
    this.form.markAllAsTouched();
    const filter = this.buildFilter();
    if (!filter) return;
    this.activeFilter = filter;
    this.events.set([]);
    this.shown.set(TIMELINE_BATCH);
    this.truncated.set(new Map());
    this.fetch(this.selectedNodes(), filter);
  }

  protected showMore(): void {
    this.shown.update((n) => n + TIMELINE_BATCH);
  }

  loadOlder(): void {
    if (!this.activeFilter) return;
    // Per node, continue from its oldest event (the API returns newest first, `until` inclusive).
    const pending = [...this.truncated().entries()];
    this.truncated.set(new Map());
    this.shown.set(this.events().length + TIMELINE_BATCH); // the timeline continues with the older events
    for (const [nodeId, oldest] of pending) {
      const node = this.discovery.find(nodeId);
      if (node) this.fetch([node], { ...this.activeFilter, until: oldest }, true);
    }
  }

  private selectedNodes(): NodeConfig[] {
    const chosen = new Set(this.form.getRawValue().nodes);
    const states = this.monitoring.states();
    const offline = states.filter((s) => s.health !== null && !isOnline(s)).map((s) => s.node.id);
    this.skipped.set(offline.filter((id) => chosen.has(id)));
    return this.discovery.nodes().filter((n) => chosen.has(n.id) && !offline.includes(n.id));
  }

  private fetch(nodes: NodeConfig[], filter: EventFilter, append = false): void {
    if (!append) this.request?.unsubscribe(); // a new search cancels the previous one
    this.loading.set(true);
    const subscription = this.monitoring.fetchEvents(nodes, filter).subscribe((answers) => {
      const failures = answers.filter((a) => !a.result.ok).map((a) => ({ nodeId: a.node.id, error: a.result.error! }));
      this.failures.set(append ? [...this.failures(), ...failures] : failures);
      let merged = this.events();
      const truncated = new Map(this.truncated());
      for (const answer of answers) {
        const list = answer.result.data?.events ?? [];
        const before = merged.length;
        merged = mergeEvents(merged, list);
        const progressed = merged.length > before;
        if (list.length >= filter.limit && progressed) truncated.set(answer.node.id, list[list.length - 1].timestamp);
      }
      this.events.set(merged);
      this.truncated.set(truncated);
      this.fetchedAt.set(new Date());
      this.loading.set(false);
      this.loaded.set(true);
    });
    if (!append) this.request = subscription;
  }
}
