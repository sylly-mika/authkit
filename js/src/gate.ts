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
  send: typeof fetch;
  refused: Response | null;
  resolve: (response: Response) => void;
  reject: (reason: unknown) => void;
};

const READS = new Set(["GET", "HEAD", "OPTIONS"]);

function forever(): Promise<Response> {
  return new Promise<Response>(() => {});
}

export function createSessionGate(options: { ignore?: (url: string) => boolean } = {}): SessionGate {
  let user: SessionUser | null = null;
  let endedUser: SessionUser | null = null;
  let spent = false;
  let draining = false;
  let people = 0;
  let resumes = 0;
  const queue: Held[] = [];
  const listeners = new Set<() => void>();

  function setEnded(next: SessionUser | null): void {
    if (endedUser === next) return;
    endedUser = next;
    for (const listener of [...listeners]) listener();
  }

  function end(): void {
    if (endedUser === null) setEnded(user);
  }

  function hold(request: Request, send: typeof fetch, refused: Response | null): Promise<Response> {
    return new Promise<Response>((resolve, reject) => {
      const { signal } = request;
      if (signal.aborted) {
        reject(signal.reason);
        return;
      }
      const held: Held = { request, send, refused, resolve, reject };
      queue.push(held);
      signal.addEventListener(
        "abort",
        () => {
          const index = queue.indexOf(held);
          if (index === -1) return;
          queue.splice(index, 1);
          reject(signal.reason);
        },
        { once: true },
      );
    });
  }

  async function drain(): Promise<void> {
    if (draining) return;
    draining = true;
    // WHY: the caller adopts the new session right after resume, so no repeat may leave before resume returns.
    await null;
    while (endedUser === null) {
      const held = queue.shift();
      if (held === undefined) break;
      const person = people;
      const round = resumes;
      try {
        const response = await held.send(held.request);
        if (response.status === 401 && person === people && round === resumes) end();
        held.resolve(response);
      } catch (error) {
        held.reject(error);
      }
    }
    draining = false;
  }

  function wrap(send: typeof fetch): typeof fetch {
    const gated: typeof fetch = async (input, init) => {
      const url = input instanceof Request ? input.url : String(input);
      if (user === null || options.ignore?.(url)) return send(input, init);
      const person = people;
      const round = resumes;
      const method = (init?.method ?? (input instanceof Request ? input.method : "GET")).toUpperCase();
      if (READS.has(method)) {
        const response = await send(input, init);
        if (response.status === 401 && person === people && round === resumes) end();
        return response;
      }
      if (spent) return forever();
      const request = new Request(input, init);
      // WHY: a new write must not overtake the held ones, or the older save would overwrite the newer.
      if (endedUser !== null || draining) return hold(request, send, null);
      const response = await send(request.clone());
      if (response.status !== 401 || person !== people) return response;
      if (spent) return forever();
      const answer = hold(request, send, response);
      if (round === resumes) end();
      void drain();
      return answer;
    };
    return gated;
  }

  function setUser(next: SessionUser | null): void {
    if (spent) return;
    const samePerson = next !== null && next.id === user?.id;
    user = next === null ? null : { id: next.id, email: next.email };
    if (samePerson) return;
    people += 1;
    for (const held of queue.splice(0)) {
      held.resolve(held.refused ?? new Response(null, { status: 401 }));
    }
    setEnded(null);
  }

  function resume(userId: string): boolean {
    if (spent || user === null) return false;
    if (userId !== user.id) {
      spent = true;
      queue.length = 0;
      return false;
    }
    resumes += 1;
    setEnded(null);
    void drain();
    return true;
  }

  function subscribe(listener: () => void): () => void {
    listeners.add(listener);
    return () => {
      listeners.delete(listener);
    };
  }

  return { wrap, setUser, subscribe, ended: () => endedUser, resume };
}
