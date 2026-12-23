import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createTestApp, type TestCtx } from './helpers/app.js';
import { Api } from './helpers/client.js';
import { SimulatedHost } from './helpers/simulated-host.js';
import { randomUUID } from 'node:crypto';

let t: TestCtx; let api: Api;
beforeAll(async () => { t = await createTestApp(); api = new Api(t); });
afterAll(async () => { await t.close(); });

describe('workspaces (metadata only)', () => {
  it('CRUD with pagination, device access check, and no authorization implied', async () => {
    const u = await api.user(); const other = await api.user();
    const host = new SimulatedHost(t); const id = await host.enrollAndOnline(api, u);
    const tab = { id: randomUUID(), label: 'build', cwd: '/home/dtterm/src' };
    const w = await api.ok('createWorkspace', { body: { name: 'Dev', device_id: id, tabs: [tab] }, s: u }, 201);
    expect(w).toMatchObject({ name: 'Dev', device_id: id, tabs: [tab] });
    for (let i = 0; i < 2; i++) { t.clock.advance(5); await api.ok('createWorkspace', { body: { name: `w${i}` }, s: u }, 201); }
    const p1 = await api.ok('listWorkspaces', { s: u, query: { limit: 2 } }); expect(p1.items).toHaveLength(2);
    const p2 = await api.ok('listWorkspaces', { s: u, query: { limit: 2, cursor: p1.next_cursor } }); expect(p2.items).toHaveLength(1);
    const up = await api.ok('updateWorkspace', { params: { workspaceId: w.id }, body: { name: 'Renamed', tabs: [] }, s: u });
    expect(up).toMatchObject({ name: 'Renamed', tabs: [], device_id: id });
    expect((await api.ok('updateWorkspace', { params: { workspaceId: w.id }, body: { device_id: null }, s: u })).device_id).toBeNull();
    // another user cannot reference my device, nor read/modify my workspace
    await api.err('createWorkspace', 404, 'not_found', { body: { name: 'x', device_id: id }, s: other });
    await api.err('getWorkspace', 404, 'not_found', { params: { workspaceId: w.id }, s: other });
    // limits and validation
    const many = Array.from({ length: 51 }, () => ({ id: randomUUID(), label: 't' }));
    await api.err('createWorkspace', 400, 'validation_failed', { body: { name: 'big', tabs: many }, s: u, skipValidation: true });
    await api.err('createWorkspace', 400, 'validation_failed', { body: { name: 'x', tabs: [{ id: randomUUID(), label: 't', session_id: randomUUID() }] }, s: u });
    await api.err('updateWorkspace', 400, 'validation_failed', { params: { workspaceId: w.id }, body: {}, s: u, skipValidation: true });
    await api.ok('deleteWorkspace', { params: { workspaceId: w.id }, s: u }, 204);
    await api.err('getWorkspace', 404, 'not_found', { params: { workspaceId: w.id }, s: u });
    await api.err('getWorkspace', 404, 'not_found', { params: { workspaceId: 'not-a-uuid' }, s: u });
  });

  it('a workspace never grants access: grants are rechecked and sessions may be linked to it', async () => {
    const owner = await api.user(); const guest = await api.user();
    const host = new SimulatedHost(t); const id = await host.enrollAndOnline(api, owner);
    const ws = await api.ok('createWorkspace', { body: { name: 'mine', device_id: null }, s: guest }, 201);
    await api.err('createTerminalGrant', 404, 'not_found', { params: { deviceId: id }, body: { cols: 80, rows: 24, workspace_id: ws.id }, s: guest });
    const g = await api.ok('createTerminalGrant', { params: { deviceId: id }, body: { cols: 80, rows: 24, workspace_id: (await api.ok('createWorkspace', { body: { name: 'o' }, s: owner }, 201)).id }, s: owner }, 201);
    expect(g.session.workspace_id).toBeTruthy();
    await api.err('createTerminalGrant', 404, 'not_found', { params: { deviceId: id }, body: { cols: 80, rows: 24, workspace_id: ws.id }, s: owner }); // someone else's workspace
  });
});
