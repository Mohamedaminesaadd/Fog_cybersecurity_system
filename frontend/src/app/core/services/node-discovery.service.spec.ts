import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';

import { NodeDiscoveryService, isPrivateAddress, parseNodeList } from './node-discovery.service';

describe('NodeDiscoveryService', () => {
  it('monitors the four deployed nodes by default', () => {
    TestBed.configureTestingModule({ providers: [provideHttpClient(), provideHttpClientTesting()] });
    const nodes = TestBed.inject(NodeDiscoveryService).nodes();

    expect(nodes.map((n) => n.baseUrl)).toEqual([
      'http://10.8.0.1:8800', 'http://10.8.0.3:8800', 'http://10.8.0.4:8800', 'http://10.8.0.5:8800',
    ]);
  });

  it('only accepts private IP addresses (plain HTTP inside WireGuard, addressed by IP)', () => {
    for (const host of ['10.8.0.1', '127.0.0.51', '172.20.1.1', '192.168.1.5', '::1', 'fd00::5']) {
      expect(isPrivateAddress(host)).toBe(true);
    }
    for (const host of ['8.8.8.8', '172.32.0.1', 'fog-01.local', 'example.com', '999.1.1.1', '2001:db8::1']) {
      expect(isPrivateAddress(host)).toBe(false);
    }
  });

  it.each([
    [[{ id: 'FOG-01', host: '8.8.8.8', port: 8800 }], 'private IP'],
    [[{ id: 'bad id!', host: '10.8.0.1', port: 8800 }], 'invalid id'],
    [[{ id: 'FOG-01', host: '10.8.0.1', port: 0 }], 'invalid port'],
    [[{ id: 'FOG-01', host: '10.8.0.1', port: 8800 }, { id: 'FOG-01', host: '10.8.0.3', port: 8800 }], 'twice'],
    [[], 'non-empty'],
  ])('refuses an invalid node list (%#)', (nodes, message) => {
    expect(() => parseNodeList(nodes)).toThrow(message);
  });

  describe('runtime configuration file', () => {
    let service: NodeDiscoveryService;
    let http: HttpTestingController;

    beforeEach(() => {
      TestBed.configureTestingModule({ providers: [provideHttpClient(), provideHttpClientTesting()] });
      service = TestBed.inject(NodeDiscoveryService);
      http = TestBed.inject(HttpTestingController);
    });

    it('replaces the node list when the file is valid', async () => {
      const loading = service.load();
      http.expectOne('fogshield.config.json').flush({
        nodes: [{ id: 'FOG-02', host: '127.0.0.1', port: 8800 }], refreshIntervalSeconds: 30,
      });
      await loading;

      expect(service.nodes().map((n) => n.id)).toEqual(['FOG-02']);
      expect(service.settings().refreshIntervalSeconds).toBe(30);
      expect(service.source()).toBe('file');
    });

    it('keeps the defaults when the file is absent', async () => {
      const loading = service.load();
      http.expectOne('fogshield.config.json').flush('missing', { status: 404, statusText: 'Not Found' });
      await loading;

      expect(service.nodes()).toHaveLength(4);
      expect(service.configError()).toBeNull();
    });

    it('keeps the defaults and says why when the file is invalid', async () => {
      const loading = service.load();
      http.expectOne('fogshield.config.json').flush({ nodes: [{ id: 'X', host: '203.0.113.5', port: 8800 }] });
      await loading;

      expect(service.nodes()).toHaveLength(4);
      expect(service.configError()).toContain('private IP');
    });
  });
});
