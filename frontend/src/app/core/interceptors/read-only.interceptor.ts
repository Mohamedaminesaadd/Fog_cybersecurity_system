import { HttpErrorResponse, HttpInterceptorFn } from '@angular/common/http';
import { inject } from '@angular/core';
import { throwError } from 'rxjs';

import { NodeDiscoveryService } from '../services/node-discovery.service';

/**
 * The dashboard is monitoring-only: whatever a component asks, no request
 * other than GET ever leaves for a fog node (no alerts, rounds or votes are
 * submitted from the browser), and no credentials are attached.
 */
export const readOnlyInterceptor: HttpInterceptorFn = (request, next) => {
  const nodes = inject(NodeDiscoveryService).nodes();
  const toNode = nodes.some((node) => request.url.startsWith(node.baseUrl + '/'));
  if (!toNode) return next(request);
  if (request.method !== 'GET') {
    return throwError(() => new HttpErrorResponse({
      url: request.url, status: 0,
      error: { detail: `refused by the dashboard: ${request.method} to a fog node (monitoring is read-only)` },
    }));
  }
  return next(request.clone({ withCredentials: false }));
};
