// OURCOMPUTE streaming wrapper — response-streaming function behind a Function
// URL (RESPONSE_STREAM mode). API Gateway caps Lambda integrations at ~30s;
// contributed nodes can take minutes. Same logic as the buffered Python
// function: invoke it synchronously, write its response through the stream.
//
// True streaming: when the Python target answers with a stream directive
// (x-ourcompute-stream — it means the node is dialled into the libp2p router), we
// fetch the router ourselves and pipe its NDJSON events through as OpenAI SSE
// chunks as they land. The ledger entry gets written via an async invoke when
// the stream finishes.
import { LambdaClient, InvokeCommand } from "@aws-sdk/client-lambda";

const client = new LambdaClient({});
const ROUTER = process.env.OURCOMPUTE_ROUTER || "";
const SECRET = process.env.ROUTER_SECRET || "";

export const handler = awslambda.streamifyResponse(
  async (event, responseStream, context) => {
    let resp;
    try {
      const out = await client.send(new InvokeCommand({
        FunctionName: process.env.TARGET_FUNCTION,
        InvocationType: "RequestResponse",
        Payload: JSON.stringify(event),
      }));
      resp = JSON.parse(Buffer.from(out.Payload).toString("utf8"));
      if (typeof resp.statusCode !== "number") resp = { statusCode: 200, body: out.Payload };
    } catch (e) {
      resp = { statusCode: 502, body: JSON.stringify({ error: "stream invoke failed" }) };
    }
    const headers = Object.assign({}, resp.headers || {});
    // the function URL layer adds its own ACAO — strip the inner one so the
    // browser never sees the header twice
    for (const k of Object.keys(headers)) if (k.toLowerCase() === "access-control-allow-origin") delete headers[k];

    if (ROUTER && headers["x-ourcompute-stream"] === "1") {
      let d = null;
      try { d = JSON.parse(resp.body); } catch { /* not a directive */ }
      if (d && d.route) return streamFromRouter(d, responseStream);
    }

    responseStream = awslambda.HttpResponseStream.from(responseStream,
      { statusCode: resp.statusCode || 200, headers: Object.assign({}, headers, { "Content-Type": "application/json" }) });
    if (resp.body) {
      const body = typeof resp.body === "string" ? resp.body : Buffer.from(resp.body).toString("utf8");
      responseStream.write(body);
    }
    responseStream.end();
  }
);

function sseChunk(d, delta, finish, usage) {
  const c = { id: d.id || "chatcmpl-stream", object: "chat.completion.chunk",
    created: Math.floor(Date.now() / 1000), model: d.model || (d.route && d.route.model) || "",
    choices: [{ index: 0, delta, finish_reason: finish || null }] };
  if (usage) c.usage = usage;
  return "data: " + JSON.stringify(c) + "\n\n";
}

async function streamFromRouter(d, responseStream) {
  responseStream = awslambda.HttpResponseStream.from(responseStream, {
    statusCode: 200,
    headers: { "Content-Type": "text/event-stream", "Cache-Control": "no-cache" },
  });
  let final = null;
  try {
    const r = await fetch(ROUTER + "/route", {
      method: "POST",
      headers: { "content-type": "application/json", "X-Router-Secret": SECRET },
      body: JSON.stringify(d.route),
    });
    if (!r.ok) {
      console.error("router stream http", r.status, (await r.text()).slice(0, 200));
    } else {
      const dec = new TextDecoder();
      let buf = "";
      for await (const chunk of r.body) {
        buf += dec.decode(chunk, { stream: true });
        let nl;
        while ((nl = buf.indexOf("\n")) >= 0) {
          const line = buf.slice(0, nl).trim();
          buf = buf.slice(nl + 1);
          if (!line) continue;
          let ev;
          try { ev = JSON.parse(line); } catch { continue; }
          if (ev.type === "thinking" && ev.delta) {
            responseStream.write(sseChunk(d, { reasoning_content: ev.delta }));
          } else if (ev.type === "token" && ev.delta) {
            responseStream.write(sseChunk(d, { content: ev.delta }));
          } else if (ev.type === "tool_call") {
            responseStream.write(sseChunk(d, { tool_calls: [{ index: 0,
              id: "call_" + Math.random().toString(36).slice(2, 10), type: "function",
              function: { name: ev.name, arguments: ev.args ? JSON.stringify(ev.args) : "{}" } }] }));
          } else if (ev.type === "result") {
            final = ev;
          }
        }
      }
    }
    const tok = (final && final.tokens) || 0;
    responseStream.write(sseChunk(d, {}, (final && final.finish_reason) || "stop",
      { prompt_tokens: 0, completion_tokens: tok, total_tokens: tok }));
    responseStream.write("data: [DONE]\n\n");
    responseStream.end();
  } catch (e) {
    console.error("router stream:", e);
    try {
      responseStream.write(sseChunk(d, {}, "stop"));
      responseStream.write("data: [DONE]\n\n");
      responseStream.end();
    } catch { /* stream already closed */ }
  }
  // ledger: tell the target what happened (async invoke, fire-and-forget but
  // awaited so the environment isn't frozen before it sends)
  if (d.task_id) {
    try {
      await client.send(new InvokeCommand({
        FunctionName: process.env.TARGET_FUNCTION,
        InvocationType: "Event",
        Payload: JSON.stringify({
          requestContext: { http: { method: "POST" } },
          rawPath: "/api/internal/stream-result",
          headers: { "x-router-secret": SECRET },
          body: JSON.stringify({ task_id: d.task_id, result: final && final.text,
            thinking: final && final.thinking, tokens: final && final.tokens,
            error: final && final.error }),
        }),
      }));
    } catch (e) { console.error("ledger invoke:", e); }
  }
}
