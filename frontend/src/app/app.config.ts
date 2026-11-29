import { provideHttpClient, withFetch, withInterceptors } from '@angular/common/http';
import { ApplicationConfig, inject, provideAppInitializer, provideBrowserGlobalErrorListeners } from '@angular/core';
import { provideRouter, withComponentInputBinding } from '@angular/router';

import { routes } from './app.routes';
import { readOnlyInterceptor } from './core/interceptors/read-only.interceptor';
import { NodeDiscoveryService } from './core/services/node-discovery.service';

export const appConfig: ApplicationConfig = {
  providers: [
    provideBrowserGlobalErrorListeners(),
    provideRouter(routes, withComponentInputBinding()),
    provideHttpClient(withFetch(), withInterceptors([readOnlyInterceptor])),
    // Which nodes to monitor: environment defaults, or fogshield.config.json if present.
    provideAppInitializer(() => inject(NodeDiscoveryService).load()),
  ],
};
