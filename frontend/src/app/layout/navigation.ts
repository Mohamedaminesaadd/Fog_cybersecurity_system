/** The six pages of the dashboard, in navigation order. */
export const NAVIGATION = [
  { path: '/overview', label: 'Overview', description: 'Security operations at a glance', icon: 'overview' },
  { path: '/nodes', label: 'Nodes', description: 'Fog nodes, collectors and peers', icon: 'nodes' },
  { path: '/events', label: 'Events', description: 'Security events timeline', icon: 'events' },
  { path: '/alerts', label: 'Alerts', description: 'Security alerts by severity', icon: 'alerts' },
  { path: '/voting', label: 'Voting', description: 'Collaborative voting rounds', icon: 'voting' },
  { path: '/health', label: 'Health', description: 'System and component health', icon: 'health' },
] as const;
