/**
 * Default dashboard settings (development server). No secrets belong here: this
 * file is shipped to the browser. Operators can override the node list without
 * rebuilding through `fogshield.config.json` (see docs/frontend.md).
 */
export const environment = {
  production: false,
  /** The fog nodes to monitor; each is queried directly (no central server). */
  nodes: [
    { id: 'FOG-01', host: '10.8.0.1', port: 8800 },
    { id: 'FOG-02', host: '10.8.0.3', port: 8800 },
    { id: 'FOG-03', host: '10.8.0.4', port: 8800 },
    { id: 'FOG-04', host: '10.8.0.5', port: 8800 },
  ],
  refreshIntervalSeconds: 15,
  requestTimeoutSeconds: 5,
  /** Bounded requests: most alerts and rounds fetched per node and refresh. */
  alertsLimit: 200,
  roundsLimit: 200,
  /** Events fetched per node and page of the events table. */
  eventsLimit: 200,
  /** Hours shown by the events-over-time chart (GET /events/timeline). */
  timelineHours: 24,
  /** Optional runtime configuration, next to index.html. */
  configUrl: 'fogshield.config.json',
};

export type Environment = typeof environment;
