// realtime/src/server.ts
import express from 'express';
import { createServer, Server as HttpServer } from 'node:http';
import { Server } from 'socket.io';
import type { Authenticator, Identity } from './auth';
import { toDeviceEvent, toJobEvent } from './events';

export interface RealtimeServer {
  app: express.Express;
  httpServer: HttpServer;
  io: Server;
  publishDevice(row: Record<string, unknown>): boolean;
  publishJob(row: Record<string, unknown>, orgId: string | null): boolean;
  close(): Promise<void>;
}

export const room = (orgId: string) => `org:${orgId}`;

export function createRealtimeServer(options: { authenticator: Authenticator; allowedOrigins: string[] }): RealtimeServer {
  const app = express();
  app.disable('x-powered-by');
  const httpServer = createServer(app);
  const io = new Server(httpServer, { cors: { origin: options.allowedOrigins }, serveClient: false });

  app.get('/health', (_req, res) => {
    res.json({ status: 'ok', clients: io.engine.clientsCount });
  });

  // Every socket must present a valid Supabase access token.
  io.use(async (socket, next) => {
    const token = socket.handshake.auth?.token;
    if (typeof token !== 'string' || !token) return next(new Error('unauthorized'));
    let identity: Identity | null = null;
    try {
      identity = await options.authenticator.authenticate(token);
    } catch {
      identity = null;
    }
    if (!identity) return next(new Error('unauthorized'));
    socket.data.identity = identity;
    next();
  });

  io.on('connection', (socket) => {
    const identity = socket.data.identity as Identity;
    for (const orgId of identity.orgIds) socket.join(room(orgId));
    socket.emit('ready', { organizations: identity.orgIds.length });
  });

  return {
    app,
    httpServer,
    io,
    publishDevice(row) {
      const event = toDeviceEvent(row);
      if (!event) return false;
      io.to(room(event.orgId)).emit('device:update', event.payload);
      return true;
    },
    publishJob(row, orgId) {
      const event = toJobEvent(row, orgId);
      if (!event) return false;
      io.to(room(event.orgId)).emit('job:update', event.payload);
      return true;
    },
    close: () => new Promise<void>((resolve) => io.close(() => resolve())),
  };
}
