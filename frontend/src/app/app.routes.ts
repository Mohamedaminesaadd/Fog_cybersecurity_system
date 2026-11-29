import { Routes } from '@angular/router';

export const routes: Routes = [
  { path: '', pathMatch: 'full', redirectTo: 'overview' },
  { path: 'overview', title: 'Overview · FogShield', data: { title: 'Overview' },
    loadComponent: () => import('./features/overview/overview').then((m) => m.OverviewPage) },
  { path: 'nodes', title: 'Fog nodes · FogShield', data: { title: 'Fog nodes' },
    loadComponent: () => import('./features/nodes/nodes').then((m) => m.NodesPage) },
  { path: 'nodes/:id', title: 'Fog node · FogShield', data: { title: 'Fog node' },
    loadComponent: () => import('./features/nodes/node-detail').then((m) => m.NodeDetailPage) },
  { path: 'events', title: 'Security events · FogShield', data: { title: 'Security events' },
    loadComponent: () => import('./features/events/events').then((m) => m.EventsPage) },
  { path: 'alerts', title: 'Security alerts · FogShield', data: { title: 'Security alerts' },
    loadComponent: () => import('./features/alerts/alerts').then((m) => m.AlertsPage) },
  { path: 'voting', title: 'Collaborative voting · FogShield', data: { title: 'Collaborative voting' },
    loadComponent: () => import('./features/voting/voting').then((m) => m.VotingPage) },
  { path: 'health', title: 'System health · FogShield', data: { title: 'System health' },
    loadComponent: () => import('./features/health/health').then((m) => m.HealthPage) },
  { path: '**', redirectTo: 'overview' },
];
