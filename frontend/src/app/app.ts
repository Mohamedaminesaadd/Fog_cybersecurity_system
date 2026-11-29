import { Component, DestroyRef, ElementRef, inject, signal, viewChild } from '@angular/core';
import { NavigationStart, Router, RouterOutlet } from '@angular/router';
import { filter } from 'rxjs';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';

import { MonitoringService } from './core/services/monitoring.service';
import { NodeDiscoveryService } from './core/services/node-discovery.service';
import { FooterComponent } from './layout/footer/footer';
import { HeaderComponent } from './layout/header/header';
import { SidebarComponent } from './layout/sidebar/sidebar';

@Component({
  selector: 'app-root',
  imports: [RouterOutlet, SidebarComponent, HeaderComponent, FooterComponent],
  templateUrl: './app.html',
  styleUrl: './app.scss',
})
export class App {
  private readonly monitoring = inject(MonitoringService);
  protected readonly discovery = inject(NodeDiscoveryService);
  protected readonly menuOpen = signal(false);
  private readonly main = viewChild.required<ElementRef<HTMLElement>>('main');

  constructor() {
    this.monitoring.start();
    inject(DestroyRef).onDestroy(() => this.monitoring.stop());
    // Leaving a page closes the navigation drawer.
    inject(Router).events.pipe(filter((event) => event instanceof NavigationStart), takeUntilDestroyed())
      .subscribe(() => this.menuOpen.set(false));
  }

  protected skipToContent(): void {
    this.main().nativeElement.focus();
  }
}
