import { DestroyRef, Injectable, inject, signal } from '@angular/core';

/** A coarse "now" for relative times ("12 s ago"), refreshed every few seconds. */
@Injectable({ providedIn: 'root' })
export class ClockService {
  readonly now = signal(new Date());

  constructor() {
    const handle = setInterval(() => this.now.set(new Date()), 5000);
    inject(DestroyRef).onDestroy(() => clearInterval(handle));
  }
}
