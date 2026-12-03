// Fixture for dy-uncapped-request-body.yaml.

const MAX_BODY_BYTES = 8 * 1024;

// ── Whole-body reads of an incoming request ─────────────────────────────────────────────────
async function handleActuate(request: Request, env: Env): Promise<Response> {
  // ruleid: dy-uncapped-request-body
  const payload = await request.json();
  return json(payload);
}

export async function handleTokenPost(env: Env, request: Request): Promise<Response> {
  // ruleid: dy-uncapped-request-body
  const text = await request.text();
  // A size check after the read is too late: the memory is already spent.
  if (text.length > MAX_BODY_BYTES) {
    return json({ ok: false }, 413);
  }
  return json({ ok: true });
}

const handleUpload = async (req: Request): Promise<ArrayBuffer> => {
  // ruleid: dy-uncapped-request-body
  return req.arrayBuffer();
};

// ruleid: dy-uncapped-request-body
const handleForm = (req: Request) => req.formData();

class Router {
  async handle(incoming: Request): Promise<Blob> {
    // ruleid: dy-uncapped-request-body
    return incoming.blob();
  }
}

// ── Capped reads and reads that are not an incoming request ────────────────────────────────
async function readJsonBody(request: Request): Promise<unknown> {
  // ok: dy-uncapped-request-body
  const read = await readBodyCapped(new Response(request.body), MAX_BODY_BYTES);
  if (!read.ok) {
    return null;
  }
  return JSON.parse(read.text);
}

async function callApi(url: string): Promise<unknown> {
  const response = await fetch(url);
  // ok: dy-uncapped-request-body
  return response.json();
}

async function readAnswer(response: Response): Promise<string> {
  // ok: dy-uncapped-request-body
  return response.text();
}
