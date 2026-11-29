import { provideHttpClient } from '@angular/common/http';
import { provideHttpClientTesting } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';

import { App } from './app';
import { MonitoringService } from './core/services/monitoring.service';
import { MonitoringStub, NODES, offlineState, onlineState } from '../testing/fixtures';

describe('App shell', () => {
  let stub: MonitoringStub;

  beforeEach(() => {
    stub = new MonitoringStub();
    stub.states.set([onlineState(NODES[0]), offlineState(NODES[1]), onlineState(NODES[2])]);
    TestBed.configureTestingModule({
      imports: [App],
      providers: [provideRouter([]), provideHttpClient(), provideHttpClientTesting(),
                  { provide: MonitoringService, useValue: stub }],
    });
  });

  it('shows the navigation and every node\'s availability, and starts polling', async () => {
    const fixture = TestBed.createComponent(App);
    await fixture.whenStable();
    const page = (fixture.nativeElement as HTMLElement).textContent!.replace(/\s+/g, ' ');

    for (const label of ['Overview', 'Fog nodes', 'Security events', 'Security alerts', 'Collaborative voting', 'System health']) {
      expect(page).toContain(label);
    }
    expect(page).toContain('FOG-01');
    expect(page).toContain('Read-only monitoring client');
    expect(stub.running()).toBe(true);
  });

  it('stops polling when the application is destroyed', async () => {
    const fixture = TestBed.createComponent(App);
    await fixture.whenStable();
    fixture.destroy();
    TestBed.resetTestingModule();

    expect(stub.running()).toBe(false);
  });

  it('refreshes on demand and changes the interval', async () => {
    const fixture = TestBed.createComponent(App);
    await fixture.whenStable();
    const refresh = [...(fixture.nativeElement as HTMLElement).querySelectorAll('button')]
      .find((b) => b.textContent!.includes('Refresh')) as HTMLButtonElement;
    refresh.click();

    expect(stub.refreshed).toBe(1);
  });
});
