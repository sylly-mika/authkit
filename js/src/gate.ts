export type SessionUser = { id: string; email: string };

export type SessionGate = {
  wrap: (send: typeof fetch) => typeof fetch;
  setUser: (user: SessionUser | null) => void;
  subscribe: (listener: () => void) => () => void;
  ended: () => SessionUser | null;
  resume: (userId: string) => boolean;
};

type Held = {
  request: Request;
  resolve: (response: Response) => void;
  reject: (error: unknown) => void;
};

const READ_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

function urlOf(input: RequestInfo | URL): string {
  return input instanceof Request ? input.url : String(input);
}

function isRead(input: RequestInfo | URL, init: RequestInit | undefined): boolean {
  const method = init?.method ?? (input instanceof Request ? input.method : "GET");
  return READ_METHODS.has(method.toUpperCase());
}

export function createSessionGate(options: { ignore?: (url: string) => boolean } = {}): SessionGate {
  const listeners = new Set<() => void>();
  const queue: Held[] = [];
  let user: SessionUser | null = null;
  let ended: SessionUser | null = null;

  const end = () => {
    if (ended !== null || user === null) return;
    ended = user;
    for (const listener of [...listeners]) listener();
  };

  const hold = (request: Request) =>
    new Promise<Response>((resolve, reject) => {
      queue.push({ request, resolve, reject });
    });

  return {
    wrap: (send) => async (input: RequestInfo | URL, init?: RequestInit) => {
      if (user === null || options.ignore?.(urlOf(input))) return send(input, init);
      if (isRead(input, init)) {
        const response = await send(input, init);
        if (response.status === 401) end();
        return response;
      }
      const request = new Request(input, init);
      if (ended !== null) return hold(request);
      const response = await send(request.clone());
      if (response.status !== 401) return response;
      const held = hold(request);
      end();
      return held;
    },
    setUser: (next) => {
      user = next === null ? null : { id: next.id, email: next.email };
    },
    subscribe: (listener) => {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
    ended: () => ended,
    resume: () => false,
  };
}
