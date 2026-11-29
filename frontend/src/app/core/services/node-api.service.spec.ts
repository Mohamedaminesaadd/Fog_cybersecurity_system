import { HttpClient, provideHttpClient, withInterceptors } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';
import { firstValueFrom } from 'rxjs';
import { vi } from 'vitest';

import { readOnlyInterceptor } from '../interceptors/read-only.interceptor';
import { ApiResult, NodeApiClient } from './node-api.service';
import { NODES, alertJson, alertsJson, healthJson } from '../../../testing/fixtures';

describe('NodeApiClient (one per fog node)', () => {
  let http: HttpTestingController;
  let client: NodeApiClient;
  let clock: number;

  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [provideHttpClient(withInterceptors([readOnlyInterceptor])), provideHttpClientTesting()],
    });
    http = TestBed.inject(HttpTestingController);
    clock = 0;
    client = new NodeApiClient(NODES[0], TestBed.inject(HttpClient), () => 1000, () => clock);
  });

  afterEach(() => {
    vi.useRealTimers();
    http.verify();
  });

  function capture<T>(source: ReturnType<NodeApiClient['health']> | any): { value: ApiResult<T> | null } {
    const box: { value: ApiResult<T> | null } = { value: null };
    source.subscribe((result: ApiResult<T>) => (box.value = result));
    return box;
  }

  it('returns validated data and the measured response time', () => {
    const result = capture(client.health());
    const request = http.expectOne('http://10.8.0.1:8800/health');
    expect(request.request.method).toBe('GET');
    expect(request.request.withCredentials).toBe(false);
    clock = 23.4;
    request.flush(healthJson('FOG-01'));

    expect(result.value?.ok).toBe(true);
    expect(result.value?.data).toMatchObject({ nodeId: 'FOG-01', database: 'ok' });
    expect(result.value?.latencyMs).toBe(23.4);
  });

  it('sends bounded query parameters', () => {
    capture(client.alerts(5000));
    const request = http.expectOne((r) => r.url === 'http://10.8.0.1:8800/alerts');

    expect(request.request.params.get('limit')).toBe('1000');
    expect(request.request.params.get('scope')).toBe('local');
    request.flush(alertsJson('FOG-01', [alertJson('FOG-01', 1)]));
  });

  it('reports an unreachable node (or a response blocked by CORS) without throwing', () => {
    const result = capture(client.health());
    http.expectOne('http://10.8.0.1:8800/health').error(new ProgressEvent('error'), { status: 0 });

    expect(result.value?.ok).toBe(false);
    expect(result.value?.error).toContain('unreachable');
    expect(result.value?.data).toBeNull();
  });

  it.each([
    [403, { detail: 'caller is not a known fog node' }, 'HTTP 403: caller is not a known fog node (this browser'],
    [404, { detail: 'Not Found' }, 'HTTP 404: Not Found (endpoint not available'],
    [503, { detail: 'local storage unavailable' }, 'HTTP 503: local storage unavailable'],
  ])('explains HTTP %i answers', (status, body, expected) => {
    const result = capture(client.status());
    http.expectOne('http://10.8.0.1:8800/status').flush(body, { status, statusText: 'error' });

    expect(result.value?.ok).toBe(false);
    expect(result.value?.status).toBe(status);
    expect(result.value?.error).toContain(expected);
  });

  it('refuses an answer that does not match the API model', () => {
    const result = capture(client.health());
    http.expectOne('http://10.8.0.1:8800/health').flush({ ...healthJson('FOG-01'), peers_online: 'many' });

    expect(result.value?.ok).toBe(false);
    expect(result.value?.error).toBe('invalid response: health.peers_online: expected a number');
  });

  it('refuses an answer that is not JSON', () => {
    const result = capture(client.health());
    http.expectOne('http://10.8.0.1:8800/health').flush('<html>proxy error</html>');

    expect(result.value?.ok).toBe(false);
    expect(result.value?.error).toContain('invalid response');
  });

  it('gives up after the timeout and cancels the request', () => {
    vi.useFakeTimers();
    const result = capture(client.health());
    const request = http.expectOne('http://10.8.0.1:8800/health');

    vi.advanceTimersByTime(999);
    expect(result.value).toBeNull();
    vi.advanceTimersByTime(2);

    expect(result.value?.error).toBe('timeout after 1000 ms');
    expect(request.cancelled).toBe(true);
  });

  it('never sends anything but GET to a fog node', async () => {
    const httpClient = TestBed.inject(HttpClient);
    const refused = firstValueFrom(httpClient.post('http://10.8.0.1:8800/votes', {}));

    await expect(refused).rejects.toMatchObject({ error: { detail: expect.stringContaining('read-only') } });
    http.expectNone('http://10.8.0.1:8800/votes');
  });
});
