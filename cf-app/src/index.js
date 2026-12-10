import { DurableObject } from "cloudflare:workers";
import {
  constantTimeEqual,
  filterStateForViewer,
  getStudentFromRequest,
  hashPassword,
  normalizePhone,
  parseCourseAmountInr,
  sha256Hex,
  verifyPassword,
  verifyRazorpaySignature,
  verifyRazorpayWebhookSignature,
} from "./auth.js";
import { dispatchPushBatch } from "./push.js";

const MAX_SINGLE_MEDIA_BYTES = 4 * 1024 * 1024;
const CHUNK_SIZE = 2 * 1024 * 1024;
const MAX_CHUNKS = 1000;
const MAX_STATE_BYTES = 900 * 1024;
const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000;

export class MediaVault extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.sql.exec("CREATE TABLE IF NOT EXISTS chunks (part INTEGER PRIMARY KEY, data BLOB NOT NULL)");
  }

  async fetch(request) {
    const url = new URL(request.url);
    const part = Number(url.searchParams.get("part") ?? -1);

    if (request.method === "PUT" && Number.isInteger(part) && part >= 0) {
      const ab = await request.arrayBuffer();
      this.sql.exec("INSERT OR REPLACE INTO chunks (part, data) VALUES (?, ?)", part, ab);
      return new Response(JSON.stringify({ ok: true, bytes: ab.byteLength }), {
        headers: { "content-type": "application/json" },
      });
    }

    if (request.method === "GET" && Number.isInteger(part) && part >= 0) {
      const rows = this.sql.exec("SELECT data FROM chunks WHERE part = ?", part).toArray();
      if (!rows.length || !rows[0]?.data) return new Response("Not found", { status: 404 });
      const raw = rows[0].data;
      const u8 = raw instanceof ArrayBuffer ? new Uint8Array(raw) : new Uint8Array(raw.buffer || raw);
      const start = url.searchParams.get("start");
      const end = url.searchParams.get("end");
      if (start !== null && end !== null) {
        const s = Math.max(0, Number(start));
        const e = Math.min(u8.byteLength, Number(end));
        return new Response(u8.subarray(s, e), { status: 200 });
      }
      return new Response(u8, { status: 200 });
    }

    if (request.method === "DELETE") {
      this.sql.exec("DELETE FROM chunks");
      await this.ctx.storage.deleteAll();
      return new Response(JSON.stringify({ ok: true }), {
        headers: { "content-type": "application/json" },
      });
    }

    return new Response("Bad request", { status: 400 });
  }
}

function jsonResponse(payload, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...extraHeaders,
    },
  });
}

async function getConfigMap(env, keys) {
  const placeholders = keys.map(() => "?").join(",");
  const rows = await env.DB.prepare(`SELECT key, value FROM app_config WHERE key IN (${placeholders})`)
    .bind(...keys)
    .all();
  const map = {};
  for (const r of rows.results || []) map[r.key] = r.value;
  return map;
}

async function verifyDirectorPin(env, candidate) {
  if (!candidate || typeof candidate !== "string") return false;
  const row = await env.DB.prepare("SELECT value FROM app_config WHERE key = 'director_pin'").first();
  const expected = row?.value ? String(row.value) : "2026";
  return constantTimeEqual(candidate.trim(), expected);
}

async function readBoundedBytes(request, maxBytes) {
  const lenHeader = Number(request.headers.get("content-length") || 0);
  if (Number.isFinite(lenHeader) && lenHeader > maxBytes) {
    return { tooLarge: true, bytes: null };
  }
  if (!request.body) return { tooLarge: false, bytes: new Uint8Array(0) };

  const reader = request.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        return { tooLarge: true, bytes: null };
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    merged.set(c, offset);
    offset += c.byteLength;
  }
  return { tooLarge: false, bytes: merged };
}

async function readJsonBody(request, maxBytes = 16384) {
  const { tooLarge, bytes } = await readBoundedBytes(request, maxBytes);
  if (tooLarge) return { errorStatus: 413, error: "Payload too large" };
  try {
    return { body: JSON.parse(new TextDecoder().decode(bytes)) };
  } catch {
    return { errorStatus: 400, error: "Invalid JSON body" };
  }
}

function safeExt(filename, contentType) {
  const lower = String(filename || "").toLowerCase();
  const m = lower.match(/\.(pdf|mp4|webm|mov|m4v|jpg|jpeg|png|webp)$/);
  if (m) return m[1];
  const ct = String(contentType || "").toLowerCase();
  if (ct.includes("pdf")) return "pdf";
  if (ct.includes("mp4")) return "mp4";
  if (ct.includes("webm")) return "webm";
  if (ct.includes("png")) return "png";
  if (ct.includes("jpeg") || ct.includes("jpg")) return "jpg";
  return "bin";
}

function sanitizeFilename(raw) {
  let decoded = "file";
  try {
    decoded = decodeURIComponent(String(raw || "file"));
  } catch {
    decoded = String(raw || "file");
  }
  return decoded.replace(/[\r\n"\\\/]/g, "_").slice(0, 120) || "file";
}

function parseByteRange(header, totalSize) {
  const m = /^bytes=(\d*)-(\d*)$/i.exec(String(header || "").trim());
  if (!m || (m[1] === "" && m[2] === "")) return null;
  let start = m[1] === "" ? totalSize - Number(m[2]) : Number(m[1]);
  let end = m[2] === "" ? null : Number(m[2]);
  if (m[1] === "") {
    start = Math.max(0, totalSize - Number(m[2]));
    end = totalSize - 1;
  }
  if (!Number.isInteger(start) || start < 0 || start >= totalSize) return { invalid: true };
  if (end !== null && (!Number.isInteger(end) || end < start || end >= totalSize)) {
    if (end >= totalSize) end = totalSize - 1;
    else return { invalid: true };
  }
  return { start, end };
}

async function createSessionForStudent(env, studentId) {
  const rawToken = `${crypto.randomUUID()}-${crypto.randomUUID()}`;
  const tokenHash = await sha256Hex(rawToken);
  const now = Date.now();
  await env.DB.prepare(
    "INSERT INTO student_sessions (token_hash, student_id, created_at, expires_at) VALUES (?, ?, ?, ?)"
  )
    .bind(tokenHash, studentId, now, now + SESSION_TTL_MS)
    .run();
  return rawToken;
}

function buildPublicPaymentInfo(payCfg) {
  const razorpayEnabled = Boolean(payCfg.razorpayKeyId && payCfg.razorpayKeySecret);
  return {
    upiId: payCfg.upiId || "",
    payeeName: payCfg.payeeName || "Pathfinder Civil Services Academy",
    qrImageUrl: payCfg.qrImageUrl || "",
    razorpayEnabled,
    razorpayKeyId: razorpayEnabled ? payCfg.razorpayKeyId : "",
    handlingFeePct: Number(payCfg.handlingFeePct || 0),
  };
}

async function grantCourseFromRazorpay(env, studentId, courseId, orderId, paymentId, amountPaise) {
  const now = Date.now();
  const inrLabel = amountPaise ? `₹${Math.round(amountPaise / 100)}` : "Razorpay";
  await env.DB.batch([
    env.DB.prepare(
      "INSERT INTO enrollments (id, student_id, course_id, status, updated_at) VALUES (?, ?, ?, 'active', ?) ON CONFLICT(student_id, course_id) DO UPDATE SET status = 'active', updated_at = excluded.updated_at"
    ).bind(`enr-${crypto.randomUUID()}`, studentId, courseId, now),
    env.DB.prepare(
      "UPDATE razorpay_orders SET status = 'captured', payment_id = ?, updated_at = ? WHERE order_id = ?"
    ).bind(paymentId, now, orderId),
    env.DB.prepare(
      "INSERT INTO payment_requests (id, student_id, course_id, amount, method, utr, status, created_at, resolved_at) SELECT ?, ?, ?, ?, 'Razorpay Online', ?, 'approved', ?, ? WHERE NOT EXISTS (SELECT 1 FROM payment_requests WHERE utr = ?)"
    ).bind(`payreq-${crypto.randomUUID()}`, studentId, courseId, inrLabel, paymentId, now, now, paymentId),
  ]);
}

async function handleGetState(request, env) {
  const pin = request.headers.get("x-director-pin") || "";
  const isDirector = pin ? await verifyDirectorPin(env, pin) : false;
  const auth = await getStudentFromRequest(request, env);

  const [stateRow, cfgMap] = await Promise.all([
    env.DB.prepare("SELECT data, version, updated_at FROM app_state WHERE id = 'main'").first(),
    getConfigMap(env, ["payment_config", "vapid_public_key"]),
  ]);

  let payCfg = {};
  try { payCfg = cfgMap.payment_config ? JSON.parse(cfgMap.payment_config) : {}; } catch {}
  const paymentPublic = buildPublicPaymentInfo(payCfg);

  if (!stateRow) {
    return jsonResponse({
      ok: true,
      state: null,
      student: auth?.student || null,
      enrolledIds: auth?.enrolledIds || [],
      payment: paymentPublic,
      vapidPublicKey: cfgMap.vapid_public_key || "",
      version: 0,
      updatedAt: null,
    });
  }

  let parsed;
  try {
    parsed = JSON.parse(stateRow.data);
  } catch {
    return jsonResponse({ ok: false, error: "Stored state corrupted" }, 500);
  }

  const filtered = filterStateForViewer(parsed, auth?.enrolledIds || [], isDirector);
  return jsonResponse({
    ok: true,
    state: filtered,
    student: auth?.student || null,
    enrolledIds: auth?.enrolledIds || [],
    payment: paymentPublic,
    vapidPublicKey: cfgMap.vapid_public_key || "",
    version: stateRow.version,
    updatedAt: stateRow.updated_at,
  });
}

async function handlePutState(request, env) {
  const pin = request.headers.get("x-director-pin") || "";
  if (!(await verifyDirectorPin(env, pin))) {
    return jsonResponse({ ok: false, error: "Unauthorized" }, 401);
  }

  const { errorStatus, error, body } = await readJsonBody(request, MAX_STATE_BYTES);
  if (error) return jsonResponse({ ok: false, error }, errorStatus);

  const rawState = body?.state && typeof body.state === "object" ? body.state : body;
  if (!rawState || typeof rawState !== "object" || !Array.isArray(rawState.courses)) {
    return jsonResponse({ ok: false, error: "Missing courses array in state" }, 400);
  }

  const now = Date.now();
  if (typeof body?.newDirectorPin === "string") {
    const nextPin = body.newDirectorPin.trim();
    if (nextPin.length >= 4 && nextPin.length <= 24) {
      await env.DB.prepare(
        "INSERT INTO app_config (key, value, updated_at) VALUES ('director_pin', ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at"
      )
        .bind(nextPin, now)
        .run();
    }
  }

  const sanitized = filterStateForViewer(rawState, [], true);
  const row = await env.DB.prepare(
    "INSERT INTO app_state (id, data, version, updated_at) VALUES ('main', ?, 1, ?) ON CONFLICT(id) DO UPDATE SET data = excluded.data, version = app_state.version + 1, updated_at = excluded.updated_at RETURNING version, updated_at"
  )
    .bind(JSON.stringify(sanitized), now)
    .first();

  return jsonResponse({ ok: true, version: row?.version ?? 1, updatedAt: row?.updated_at ?? now });
}

async function handleStudentRegister(request, env) {
  const { errorStatus, error, body } = await readJsonBody(request);
  if (error) return jsonResponse({ ok: false, error }, errorStatus);

  const name = String(body?.name || "").trim();
  const phone = normalizePhone(body?.phone);
  const password = String(body?.password || "").trim();
  const exam = String(body?.exam || "UPSC / JKAS").trim().slice(0, 60);

  if (name.length < 2) return jsonResponse({ ok: false, error: "Enter full name" }, 400);
  if (!phone) return jsonResponse({ ok: false, error: "Enter valid 10-digit mobile number" }, 400);
  if (password.length < 4) return jsonResponse({ ok: false, error: "Password must be at least 4 characters" }, 400);

  const existing = await env.DB.prepare("SELECT id FROM students WHERE phone = ?").bind(phone).first();
  if (existing) {
    return jsonResponse({ ok: false, error: "Mobile number already registered. Please Login." }, 409);
  }

  const { hashHex, saltHex } = await hashPassword(password);
  const id = `stu-${crypto.randomUUID()}`;
  const now = Date.now();
  await env.DB.prepare(
    "INSERT INTO students (id, name, phone, exam, password_hash, password_salt, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)"
  )
    .bind(id, name, phone, exam, hashHex, saltHex, now)
    .run();

  const token = await createSessionForStudent(env, id);
  return jsonResponse({ ok: true, token, student: { id, name, phone, exam }, enrolledIds: [] }, 201);
}

async function handleStudentLogin(request, env) {
  const { errorStatus, error, body } = await readJsonBody(request);
  if (error) return jsonResponse({ ok: false, error }, errorStatus);

  const phone = normalizePhone(body?.phone);
  const password = String(body?.password || "").trim();
  if (!phone || !password) return jsonResponse({ ok: false, error: "Enter mobile number and password" }, 400);

  const row = await env.DB.prepare(
    "SELECT id, name, phone, exam, password_hash, password_salt FROM students WHERE phone = ?"
  )
    .bind(phone)
    .first();
  if (!row || !(await verifyPassword(password, row.password_hash, row.password_salt))) {
    return jsonResponse({ ok: false, error: "Incorrect mobile number or password" }, 401);
  }

  const token = await createSessionForStudent(env, row.id);
  const enr = await env.DB.prepare(
    "SELECT course_id FROM enrollments WHERE student_id = ? AND status = 'active'"
  )
    .bind(row.id)
    .all();

  return jsonResponse({
    ok: true,
    token,
    student: { id: row.id, name: row.name, phone: row.phone, exam: row.exam },
    enrolledIds: (enr.results || []).map((r) => r.course_id),
  });
}

async function handleFreeEnroll(request, env) {
  const auth = await getStudentFromRequest(request, env);
  if (!auth) return jsonResponse({ ok: false, error: "Please login first" }, 401);
  const { errorStatus, error, body } = await readJsonBody(request);
  if (error) return jsonResponse({ ok: false, error }, errorStatus);

  const courseId = String(body?.courseId || "");
  const stateRow = await env.DB.prepare("SELECT data FROM app_state WHERE id = 'main'").first();
  const state = stateRow ? JSON.parse(stateRow.data) : { courses: [] };
  const course = (state.courses || []).find((c) => c.id === courseId);
  if (!course) return jsonResponse({ ok: false, error: "Course not found" }, 404);
  if (!(course.isFree === true || parseCourseAmountInr(course.fee) === 0)) {
    return jsonResponse({ ok: false, error: "Paid course requires payment or Director approval" }, 403);
  }

  const now = Date.now();
  await env.DB.prepare(
    "INSERT INTO enrollments (id, student_id, course_id, status, updated_at) VALUES (?, ?, ?, 'active', ?) ON CONFLICT(student_id, course_id) DO UPDATE SET status = 'active', updated_at = excluded.updated_at"
  )
    .bind(`enr-${crypto.randomUUID()}`, auth.student.id, courseId, now)
    .run();

  const updated = new Set([...auth.enrolledIds, courseId]);
  return jsonResponse({ ok: true, enrolledIds: [...updated] });
}

async function handleEnrollRequest(request, env) {
  const auth = await getStudentFromRequest(request, env);
  if (!auth) return jsonResponse({ ok: false, error: "Please login first" }, 401);
  const { errorStatus, error, body } = await readJsonBody(request);
  if (error) return jsonResponse({ ok: false, error }, errorStatus);

  const courseId = String(body?.courseId || "");
  const method = String(body?.method || "UPI / Offline").slice(0, 40);
  const utr = String(body?.utr || "").trim().slice(0, 80);

  const stateRow = await env.DB.prepare("SELECT data FROM app_state WHERE id = 'main'").first();
  const state = stateRow ? JSON.parse(stateRow.data) : { courses: [] };
  const course = (state.courses || []).find((c) => c.id === courseId);
  if (!course) return jsonResponse({ ok: false, error: "Course not found" }, 404);

  const reqId = `payreq-${crypto.randomUUID()}`;
  await env.DB.prepare(
    "INSERT INTO payment_requests (id, student_id, course_id, amount, method, utr, status, created_at) VALUES (?, ?, ?, ?, ?, ?, 'pending', ?)"
  )
    .bind(reqId, auth.student.id, courseId, String(course.fee || "₹0"), method, utr, Date.now())
    .run();

  return jsonResponse({ ok: true, requestId: reqId, status: "pending" }, 201);
}

async function handleRazorpayOrder(request, env) {
  const auth = await getStudentFromRequest(request, env);
  if (!auth) return jsonResponse({ ok: false, error: "Please login first" }, 401);
  const { errorStatus, error, body } = await readJsonBody(request);
  if (error) return jsonResponse({ ok: false, error }, errorStatus);

  const courseId = String(body?.courseId || "");
  const [stateRow, cfgMap] = await Promise.all([
    env.DB.prepare("SELECT data FROM app_state WHERE id = 'main'").first(),
    getConfigMap(env, ["payment_config"]),
  ]);
  const payCfg = cfgMap.payment_config ? JSON.parse(cfgMap.payment_config) : {};
  if (!payCfg.razorpayKeyId || !payCfg.razorpayKeySecret) {
    return jsonResponse({ ok: false, error: "Razorpay keys not configured yet" }, 400);
  }

  const state = stateRow ? JSON.parse(stateRow.data) : { courses: [] };
  const course = (state.courses || []).find((c) => c.id === courseId);
  if (!course) return jsonResponse({ ok: false, error: "Course not found" }, 404);
  const baseInr = parseCourseAmountInr(course.fee);
  if (baseInr <= 0) return jsonResponse({ ok: false, error: "Use free enroll for ₹0 course" }, 400);

  const feePct = Math.max(0, Math.min(10, Number(payCfg.handlingFeePct || 0)));
  const totalInr = Math.round(baseInr * (1 + feePct / 100));
  const amountPaise = totalInr * 100;

  const authBasic = btoa(`${payCfg.razorpayKeyId}:${payCfg.razorpayKeySecret}`);
  const rzpRes = await fetch("https://api.razorpay.com/v1/orders", {
    method: "POST",
    headers: {
      Authorization: `Basic ${authBasic}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      amount: amountPaise,
      currency: "INR",
      payment_capture: 1,
      receipt: `pf_${courseId.slice(0, 12)}_${Date.now()}`,
      notes: { student_id: auth.student.id, course_id: courseId },
    }),
  });
  const rzpJson = await rzpRes.json().catch(() => ({}));
  if (!rzpRes.ok || !rzpJson.id) {
    return jsonResponse({ ok: false, error: rzpJson?.error?.description || "Razorpay order failed" }, 502);
  }

  const now = Date.now();
  await env.DB.prepare(
    "INSERT INTO razorpay_orders (order_id, student_id, course_id, amount_paise, status, created_at, updated_at) VALUES (?, ?, ?, ?, 'created', ?, ?)"
  )
    .bind(rzpJson.id, auth.student.id, courseId, amountPaise, now, now)
    .run();

  return jsonResponse({
    ok: true,
    orderId: rzpJson.id,
    amount: rzpJson.amount,
    currency: rzpJson.currency,
    keyId: payCfg.razorpayKeyId,
  });
}

async function handleRazorpayVerify(request, env) {
  const auth = await getStudentFromRequest(request, env);
  if (!auth) return jsonResponse({ ok: false, error: "Please login first" }, 401);
  const { errorStatus, error, body } = await readJsonBody(request);
  if (error) return jsonResponse({ ok: false, error }, errorStatus);

  const { courseId, razorpay_order_id, razorpay_payment_id, razorpay_signature } = body || {};
  if (!courseId || !razorpay_order_id || !razorpay_payment_id || !razorpay_signature) {
    return jsonResponse({ ok: false, error: "Missing Razorpay payment fields" }, 400);
  }

  const cfgMap = await getConfigMap(env, ["payment_config"]);
  const payCfg = cfgMap.payment_config ? JSON.parse(cfgMap.payment_config) : {};
  if (!payCfg.razorpayKeySecret) return jsonResponse({ ok: false, error: "Razorpay not configured" }, 400);

  const valid = await verifyRazorpaySignature(
    razorpay_order_id,
    razorpay_payment_id,
    razorpay_signature,
    payCfg.razorpayKeySecret
  );
  if (!valid) return jsonResponse({ ok: false, error: "Invalid payment signature" }, 400);

  const ord = await env.DB.prepare("SELECT amount_paise FROM razorpay_orders WHERE order_id = ?")
    .bind(razorpay_order_id)
    .first();
  await grantCourseFromRazorpay(
    env,
    auth.student.id,
    courseId,
    razorpay_order_id,
    razorpay_payment_id,
    ord?.amount_paise || 0
  );

  const updated = new Set([...auth.enrolledIds, courseId]);
  return jsonResponse({ ok: true, enrolledIds: [...updated] });
}

async function handleRazorpayReconcile(request, env) {
  const auth = await getStudentFromRequest(request, env);
  if (!auth) return jsonResponse({ ok: false, error: "Please login first" }, 401);
  const { errorStatus, error, body } = await readJsonBody(request);
  if (error) return jsonResponse({ ok: false, error }, errorStatus);

  const orderId = String(body?.orderId || "").trim();
  const ord = await env.DB.prepare(
    "SELECT order_id, student_id, course_id, amount_paise, status FROM razorpay_orders WHERE order_id = ? AND student_id = ?"
  )
    .bind(orderId, auth.student.id)
    .first();
  if (!ord) return jsonResponse({ ok: false, error: "Order not found" }, 404);
  if (ord.status === "captured") {
    return jsonResponse({ ok: true, status: "captured", message: "Course already unlocked." });
  }

  const cfgMap = await getConfigMap(env, ["payment_config"]);
  const payCfg = cfgMap.payment_config ? JSON.parse(cfgMap.payment_config) : {};
  if (!payCfg.razorpayKeyId || !payCfg.razorpayKeySecret) {
    return jsonResponse({ ok: false, error: "Razorpay keys not configured" }, 400);
  }

  const authBasic = btoa(`${payCfg.razorpayKeyId}:${payCfg.razorpayKeySecret}`);
  const rzpRes = await fetch(`https://api.razorpay.com/v1/orders/${encodeURIComponent(orderId)}/payments`, {
    headers: { Authorization: `Basic ${authBasic}` },
  });
  const listJson = await rzpRes.json().catch(() => ({}));
  const items = listJson.items || [];
  const captured = items.find((p) => p.status === "captured");
  if (captured) {
    await grantCourseFromRazorpay(env, ord.student_id, ord.course_id, orderId, captured.id, ord.amount_paise);
    return jsonResponse({
      ok: true,
      status: "captured",
      message: "Payment verified with Razorpay! Course unlocked now.",
    });
  }

  const authorized = items.find((p) => p.status === "authorized");
  if (authorized) {
    const capRes = await fetch(`https://api.razorpay.com/v1/payments/${encodeURIComponent(authorized.id)}/capture`, {
      method: "POST",
      headers: { Authorization: `Basic ${authBasic}`, "Content-Type": "application/json" },
      body: JSON.stringify({ amount: ord.amount_paise, currency: "INR" }),
    });
    if (capRes.ok) {
      await grantCourseFromRazorpay(env, ord.student_id, ord.course_id, orderId, authorized.id, ord.amount_paise);
      return jsonResponse({ ok: true, status: "captured", message: "Payment verified & course unlocked!" });
    }
  }

  const latest = items[0];
  const st = latest?.status || "cancelled";
  await env.DB.prepare("UPDATE razorpay_orders SET status = ?, payment_id = ?, updated_at = ? WHERE order_id = ?")
    .bind(st, latest?.id || null, Date.now(), orderId)
    .run();

  return jsonResponse({
    ok: true,
    status: st,
    message:
      st === "failed"
        ? "Payment failed. If amount was debited, bank/Razorpay auto-refunds in 3-5 working days."
        : "Payment not completed — no amount captured by academy.",
  });
}

async function handleRazorpayWebhook(request, env) {
  const { tooLarge, bytes } = await readBoundedBytes(request, 256 * 1024);
  if (tooLarge) return jsonResponse({ ok: false, error: "Payload too large" }, 413);
  const rawBody = new TextDecoder().decode(bytes);
  const sig = request.headers.get("x-razorpay-signature") || "";

  const cfgMap = await getConfigMap(env, ["payment_config"]);
  const payCfg = cfgMap.payment_config ? JSON.parse(cfgMap.payment_config) : {};
  const secret = payCfg.razorpayWebhookSecret || payCfg.razorpayKeySecret || "";
  if (!(await verifyRazorpayWebhookSignature(rawBody, sig, secret))) {
    return jsonResponse({ ok: false, error: "Invalid webhook signature" }, 401);
  }

  let evt;
  try { evt = JSON.parse(rawBody); } catch { return jsonResponse({ ok: false }, 400); }

  if (evt.event === "payment.captured") {
    const pay = evt.payload?.payment?.entity;
    if (pay?.order_id) {
      const ord = await env.DB.prepare(
        "SELECT student_id, course_id, amount_paise FROM razorpay_orders WHERE order_id = ?"
      )
        .bind(pay.order_id)
        .first();
      if (ord) {
        await grantCourseFromRazorpay(env, ord.student_id, ord.course_id, pay.order_id, pay.id, ord.amount_paise);
      }
    }
  } else if (evt.event === "refund.processed" || evt.event === "refund.created") {
    const ref = evt.payload?.refund?.entity;
    if (ref?.payment_id) {
      const ord = await env.DB.prepare(
        "SELECT order_id, student_id, course_id FROM razorpay_orders WHERE payment_id = ?"
      )
        .bind(ref.payment_id)
        .first();
      if (ord) {
        await env.DB.batch([
          env.DB.prepare("UPDATE razorpay_orders SET status = 'refunded', updated_at = ? WHERE order_id = ?").bind(
            Date.now(),
            ord.order_id
          ),
          env.DB.prepare("DELETE FROM enrollments WHERE student_id = ? AND course_id = ?").bind(
            ord.student_id,
            ord.course_id
          ),
        ]);
      }
    }
  }
  return jsonResponse({ ok: true });
}

async function handleDirectorOverview(request, env) {
  const pin = request.headers.get("x-director-pin") || "";
  if (!(await verifyDirectorPin(env, pin))) return jsonResponse({ ok: false, error: "Unauthorized" }, 401);

  const [studentsRes, enrollRes, reqRes, rzpRes, pushCntRow, cfgMap] = await Promise.all([
    env.DB.prepare("SELECT id, name, phone, exam, created_at FROM students ORDER BY created_at DESC LIMIT 200").all(),
    env.DB.prepare("SELECT student_id, course_id FROM enrollments WHERE status = 'active'").all(),
    env.DB.prepare(
      "SELECT pr.id, pr.student_id, pr.course_id, pr.amount, pr.method, pr.utr, pr.status, pr.created_at, s.name AS student_name, s.phone AS student_phone FROM payment_requests pr LEFT JOIN students s ON s.id = pr.student_id ORDER BY CASE WHEN pr.status = 'pending' THEN 0 ELSE 1 END, pr.created_at DESC LIMIT 100"
    ).all(),
    env.DB.prepare(
      "SELECT ro.order_id, ro.student_id, ro.course_id, ro.amount_paise, ro.status, ro.payment_id, ro.created_at, s.name AS student_name, s.phone AS student_phone FROM razorpay_orders ro LEFT JOIN students s ON s.id = ro.student_id ORDER BY ro.created_at DESC LIMIT 50"
    ).all(),
    env.DB.prepare("SELECT COUNT(*) AS cnt FROM push_subscriptions").first(),
    getConfigMap(env, ["payment_config"]),
  ]);

  const enrByStudent = {};
  for (const r of enrollRes.results || []) {
    if (!enrByStudent[r.student_id]) enrByStudent[r.student_id] = [];
    enrByStudent[r.student_id].push(r.course_id);
  }
  const students = (studentsRes.results || []).map((s) => ({
    ...s,
    enrolledIds: enrByStudent[s.id] || [],
  }));

  let payCfg = {};
  try { payCfg = cfgMap.payment_config ? JSON.parse(cfgMap.payment_config) : {}; } catch {}

  return jsonResponse({
    ok: true,
    students,
    requests: reqRes.results || [],
    razorpayOrders: rzpRes.results || [],
    pushSubscribers: Number(pushCntRow?.cnt || 0),
    paymentConfig: {
      upiId: payCfg.upiId || "",
      payeeName: payCfg.payeeName || "Pathfinder Civil Services Academy",
      qrImageUrl: payCfg.qrImageUrl || "",
      handlingFeePct: Number(payCfg.handlingFeePct || 0),
      razorpayKeyId: payCfg.razorpayKeyId || "",
      hasSecret: Boolean(payCfg.razorpayKeySecret),
      hasWebhookSecret: Boolean(payCfg.razorpayWebhookSecret),
    },
  });
}

async function handleDirectorRefund(request, env) {
  const pin = request.headers.get("x-director-pin") || "";
  if (!(await verifyDirectorPin(env, pin))) return jsonResponse({ ok: false, error: "Unauthorized" }, 401);
  const { errorStatus, error, body } = await readJsonBody(request);
  if (error) return jsonResponse({ ok: false, error }, errorStatus);

  const { orderId, paymentId } = body || {};
  if (!paymentId) return jsonResponse({ ok: false, error: "Missing paymentId" }, 400);

  const cfgMap = await getConfigMap(env, ["payment_config"]);
  const payCfg = cfgMap.payment_config ? JSON.parse(cfgMap.payment_config) : {};
  if (!payCfg.razorpayKeyId || !payCfg.razorpayKeySecret) {
    return jsonResponse({ ok: false, error: "Razorpay keys not configured" }, 400);
  }

  const authBasic = btoa(`${payCfg.razorpayKeyId}:${payCfg.razorpayKeySecret}`);
  const refRes = await fetch(`https://api.razorpay.com/v1/payments/${encodeURIComponent(paymentId)}/refund`, {
    method: "POST",
    headers: { Authorization: `Basic ${authBasic}`, "Content-Type": "application/json" },
    body: JSON.stringify({ speed: "optimum" }),
  });
  const refJson = await refRes.json().catch(() => ({}));
  if (!refRes.ok || !refJson.id) {
    return jsonResponse({ ok: false, error: refJson?.error?.description || "Razorpay refund failed" }, 502);
  }

  const now = Date.now();
  const ord = await env.DB.prepare("SELECT student_id, course_id FROM razorpay_orders WHERE order_id = ? OR payment_id = ?")
    .bind(orderId || "", paymentId)
    .first();
  if (ord) {
    await env.DB.batch([
      env.DB.prepare("UPDATE razorpay_orders SET status = 'refunded', updated_at = ? WHERE payment_id = ?").bind(now, paymentId),
      env.DB.prepare("DELETE FROM enrollments WHERE student_id = ? AND course_id = ?").bind(ord.student_id, ord.course_id),
      env.DB.prepare("UPDATE payment_requests SET status = 'refunded', resolved_at = ? WHERE utr = ?").bind(now, paymentId),
    ]);
  }
  return jsonResponse({ ok: true, refundId: refJson.id });
}

async function handleDirectorEnroll(request, env) {
  const pin = request.headers.get("x-director-pin") || "";
  if (!(await verifyDirectorPin(env, pin))) return jsonResponse({ ok: false, error: "Unauthorized" }, 401);
  const { errorStatus, error, body } = await readJsonBody(request);
  if (error) return jsonResponse({ ok: false, error }, errorStatus);

  const { studentId, courseId, action, requestId } = body || {};
  if (!studentId || !courseId || !["grant", "revoke", "reject"].includes(action)) {
    return jsonResponse({ ok: false, error: "Invalid parameters" }, 400);
  }
  const now = Date.now();
  const stmts = [];
  if (action === "grant") {
    stmts.push(
      env.DB.prepare(
        "INSERT INTO enrollments (id, student_id, course_id, status, updated_at) VALUES (?, ?, ?, 'active', ?) ON CONFLICT(student_id, course_id) DO UPDATE SET status = 'active', updated_at = excluded.updated_at"
      ).bind(`enr-${crypto.randomUUID()}`, studentId, courseId, now)
    );
    if (requestId) {
      stmts.push(
        env.DB.prepare("UPDATE payment_requests SET status = 'approved', resolved_at = ? WHERE id = ?").bind(now, requestId)
      );
    }
  } else if (action === "revoke") {
    stmts.push(
      env.DB.prepare("DELETE FROM enrollments WHERE student_id = ? AND course_id = ?").bind(studentId, courseId)
    );
  } else if (action === "reject" && requestId) {
    stmts.push(
      env.DB.prepare("UPDATE payment_requests SET status = 'rejected', resolved_at = ? WHERE id = ?").bind(now, requestId)
    );
  }
  if (stmts.length) await env.DB.batch(stmts);
  return jsonResponse({ ok: true });
}

async function handlePostMedia(request, env) {
  const pin = request.headers.get("x-director-pin") || "";
  if (!(await verifyDirectorPin(env, pin))) {
    return jsonResponse({ ok: false, error: "Unauthorized" }, 401);
  }

  const { tooLarge, bytes } = await readBoundedBytes(request, MAX_SINGLE_MEDIA_BYTES);
  if (tooLarge) {
    return jsonResponse({ ok: false, error: "Use chunked upload for files over 20 MB" }, 413);
  }
  if (!bytes.byteLength) return jsonResponse({ ok: false, error: "Empty file body" }, 400);

  const filename = sanitizeFilename(request.headers.get("x-file-name"));
  const rawType = (request.headers.get("content-type") || "application/octet-stream").split(";")[0].trim();
  const ext = safeExt(filename, rawType);
  const contentType = ext === "pdf" ? "application/pdf" : rawType;
  const id = `${crypto.randomUUID()}.${ext}`;
  const uploadedAt = Date.now();

  await env.MEDIA.put(id, bytes, { metadata: { filename, contentType, size: bytes.byteLength, uploadedAt } });
  await env.DB.prepare(
    "INSERT INTO media_index (id, filename, content_type, size, uploaded_at, chunk_count, storage) VALUES (?, ?, ?, ?, ?, 0, 'kv')"
  )
    .bind(id, filename, contentType, bytes.byteLength, uploadedAt)
    .run();

  return jsonResponse({ ok: true, id, url: `/api/media/${id}`, filename, contentType, size: bytes.byteLength }, 201);
}

async function handleMediaChunkInit(request, env) {
  const pin = request.headers.get("x-director-pin") || "";
  if (!(await verifyDirectorPin(env, pin))) return jsonResponse({ ok: false, error: "Unauthorized" }, 401);
  const { errorStatus, error, body } = await readJsonBody(request);
  if (error) return jsonResponse({ ok: false, error }, errorStatus);

  const filename = sanitizeFilename(body?.filename);
  const rawType = String(body?.contentType || "application/octet-stream").split(";")[0].trim();
  const size = Number(body?.size || 0);
  const chunkCount = Number(body?.chunkCount || 0);
  if (!Number.isInteger(chunkCount) || chunkCount < 1 || chunkCount > MAX_CHUNKS || !Number.isFinite(size) || size <= 0) {
    return jsonResponse(
      { ok: false, error: `File must be 1 to ${MAX_CHUNKS} chunks (max ${MAX_CHUNKS * 2} MB)` },
      400
    );
  }

  const storageKind = env.MEDIA_VAULT ? "do" : "kv";
  const ext = safeExt(filename, rawType);
  const contentType = ext === "pdf" ? "application/pdf" : rawType;
  const id = `${crypto.randomUUID()}.${ext}`;
  await env.DB.prepare(
    "INSERT INTO media_index (id, filename, content_type, size, uploaded_at, chunk_count, storage) VALUES (?, ?, ?, ?, ?, ?, ?)"
  )
    .bind(id, filename, contentType, size, Date.now(), -chunkCount, storageKind)
    .run();

  return jsonResponse({ ok: true, id, chunkSize: CHUNK_SIZE, storage: storageKind }, 201);
}

async function handleMediaChunkPart(request, env, url) {
  const pin = request.headers.get("x-director-pin") || "";
  if (!(await verifyDirectorPin(env, pin))) return jsonResponse({ ok: false, error: "Unauthorized" }, 401);

  const id = String(url.searchParams.get("id") || "");
  const part = Number(url.searchParams.get("part"));
  if (!id || id.includes("/") || !Number.isInteger(part) || part < 0 || part >= MAX_CHUNKS) {
    return jsonResponse({ ok: false, error: "Invalid chunk params" }, 400);
  }

  const row = await env.DB.prepare("SELECT storage FROM media_index WHERE id = ?").bind(id).first();
  if (!row) return jsonResponse({ ok: false, error: "Upload ID not found" }, 404);

  const { tooLarge, bytes } = await readBoundedBytes(request, CHUNK_SIZE + 1024 * 1024);
  if (tooLarge) return jsonResponse({ ok: false, error: "Chunk exceeds limit" }, 413);
  if (!bytes.byteLength) return jsonResponse({ ok: false, error: "Empty chunk" }, 400);

  if (row.storage === "do" && env.MEDIA_VAULT) {
    const stub = env.MEDIA_VAULT.get(env.MEDIA_VAULT.idFromName(id));
    const putRes = await stub.fetch(`https://vault/chunk?part=${part}`, { method: "PUT", body: bytes });
    if (!putRes.ok) return jsonResponse({ ok: false, error: "Vault chunk write failed" }, 500);
  } else {
    await env.MEDIA.put(`${id}:c:${part}`, bytes);
  }
  return jsonResponse({ ok: true, part, bytes: bytes.byteLength, storage: row.storage });
}

async function handleMediaChunkComplete(request, env) {
  const pin = request.headers.get("x-director-pin") || "";
  if (!(await verifyDirectorPin(env, pin))) return jsonResponse({ ok: false, error: "Unauthorized" }, 401);
  const { errorStatus, error, body } = await readJsonBody(request);
  if (error) return jsonResponse({ ok: false, error }, errorStatus);

  const id = String(body?.id || "");
  const row = await env.DB.prepare("SELECT chunk_count FROM media_index WHERE id = ?").bind(id).first();
  if (!row) return jsonResponse({ ok: false, error: "Upload ID not found" }, 404);
  const finalCount = Math.abs(Number(row.chunk_count));
  await env.DB.prepare("UPDATE media_index SET chunk_count = ? WHERE id = ?").bind(finalCount, id).run();
  return jsonResponse({ ok: true, id, url: `/api/media/${id}`, chunkCount: finalCount });
}

async function handleGetMedia(request, env, ctx, id) {
  const metaRow = await env.DB.prepare(
    "SELECT filename, content_type, size, chunk_count, storage FROM media_index WHERE id = ?"
  )
    .bind(id)
    .first();

  if (metaRow && Number(metaRow.chunk_count) < 0) {
    return jsonResponse({ ok: false, error: "Upload incomplete" }, 404);
  }

  const chunkCount = Number(metaRow?.chunk_count || 0);
  if (chunkCount > 0) {
    const total = Number(metaRow.size);
    const useDo = metaRow.storage === "do" && Boolean(env.MEDIA_VAULT);
    const filename = sanitizeFilename(metaRow.filename || id);
    const resolvedCt = (id.toLowerCase().endsWith(".pdf") || filename.toLowerCase().endsWith(".pdf"))
      ? "application/pdf"
      : (metaRow.content_type || "application/octet-stream");
    const baseHeaders = {
      "Content-Type": resolvedCt,
      "Content-Disposition": `inline; filename="${filename}"`,
      "Accept-Ranges": "bytes",
      "Access-Control-Allow-Origin": "*",
      "Cache-Control": "public, max-age=31536000, immutable",
      "X-Content-Type-Options": "nosniff",
    };

    if (request.method === "HEAD") {
      baseHeaders["Content-Length"] = String(total);
      return new Response(null, { status: 200, headers: baseHeaders });
    }

    const rangeHeader = request.headers.get("range");
    if (rangeHeader) {
      const parsed = parseByteRange(rangeHeader, total);
      if (!parsed || parsed.invalid) {
        return new Response(null, { status: 416, headers: { ...baseHeaders, "Content-Range": `bytes */${total}` } });
      }
      const partIdx = Math.floor(parsed.start / CHUNK_SIZE);
      const chunkStartByte = partIdx * CHUNK_SIZE;
      const chunkLen = Math.min(CHUNK_SIZE, total - chunkStartByte);
      const chunkEndByte = chunkStartByte + chunkLen - 1;
      const actualEnd = parsed.end === null ? chunkEndByte : Math.min(parsed.end, chunkEndByte);
      const inStart = parsed.start - chunkStartByte;
      const inEnd = actualEnd - chunkStartByte + 1;

      let slice = null;
      if (useDo) {
        const stub = env.MEDIA_VAULT.get(env.MEDIA_VAULT.idFromName(id));
        const cr = await stub.fetch(`https://vault/chunk?part=${partIdx}&start=${inStart}&end=${inEnd}`);
        if (!cr.ok) return jsonResponse({ ok: false, error: "Media chunk missing" }, 404);
        slice = await cr.arrayBuffer();
      } else {
        const buf = await env.MEDIA.get(`${id}:c:${partIdx}`, { type: "arrayBuffer" });
        if (!buf) return jsonResponse({ ok: false, error: "Media chunk missing" }, 404);
        slice = buf.slice(inStart, inEnd);
      }
      return new Response(slice, {
        status: 206,
        headers: {
          ...baseHeaders,
          "Content-Range": `bytes ${parsed.start}-${actualEnd}/${total}`,
          "Content-Length": String(slice.byteLength),
        },
      });
    }

    const { readable, writable } = new FixedLengthStream(total);
    ctx.waitUntil(
      (async () => {
        const writer = writable.getWriter();
        try {
          const stub = useDo ? env.MEDIA_VAULT.get(env.MEDIA_VAULT.idFromName(id)) : null;
          for (let i = 0; i < chunkCount; i++) {
            if (stub) {
              const cr = await stub.fetch(`https://vault/chunk?part=${i}`);
              if (!cr.ok) throw new Error("Missing DO chunk " + i);
              await writer.write(new Uint8Array(await cr.arrayBuffer()));
            } else {
              const partStream = await env.MEDIA.get(`${id}:c:${i}`, { type: "stream" });
              if (!partStream) throw new Error("Missing KV chunk " + i);
              const reader = partStream.getReader();
              while (true) {
                const { done, value } = await reader.read();
                if (done) break;
                await writer.write(value);
              }
            }
          }
          await writer.close();
        } catch (err) {
          try { await writer.abort(err); } catch {}
        }
      })()
    );
    return new Response(readable, { status: 200, headers: baseHeaders });
  }

  const rangeHeader = request.headers.get("range");
  const wantRange = Boolean(rangeHeader) && request.method === "GET";
  const result = await env.MEDIA.getWithMetadata(id, { type: wantRange ? "arrayBuffer" : "stream" });
  if (!result || result.value === null) return jsonResponse({ ok: false, error: "Media file not found" }, 404);

  const meta = result.metadata || {};
  const filename = sanitizeFilename(meta.filename || id);
  const contentType = (id.toLowerCase().endsWith(".pdf") || filename.toLowerCase().endsWith(".pdf"))
    ? "application/pdf"
    : (meta.contentType || "application/octet-stream");
  const baseHeaders = {
    "Content-Type": contentType,
    "Content-Disposition": `inline; filename="${filename}"`,
    "Accept-Ranges": "bytes",
    "Access-Control-Allow-Origin": "*",
    "Cache-Control": "public, max-age=31536000, immutable",
    "X-Content-Type-Options": "nosniff",
  };

  if (request.method === "HEAD") {
    if (result.value?.cancel) await result.value.cancel();
    if (meta.size) baseHeaders["Content-Length"] = String(meta.size);
    return new Response(null, { status: 200, headers: baseHeaders });
  }

  if (wantRange) {
    const buf = result.value;
    const total = buf.byteLength;
    const parsed = parseByteRange(rangeHeader, total);
    if (!parsed || parsed.invalid) {
      return new Response(null, { status: 416, headers: { ...baseHeaders, "Content-Range": `bytes */${total}` } });
    }
    const end = parsed.end === null ? total - 1 : parsed.end;
    const slice = buf.slice(parsed.start, end + 1);
    return new Response(slice, {
      status: 206,
      headers: {
        ...baseHeaders,
        "Content-Range": `bytes ${parsed.start}-${end}/${total}`,
        "Content-Length": String(slice.byteLength),
      },
    });
  }

  if (meta.size) baseHeaders["Content-Length"] = String(meta.size);
  return new Response(result.value, { status: 200, headers: baseHeaders });
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const { pathname } = url;

    if (pathname === "/api/health" && request.method === "GET") {
      return jsonResponse({ ok: true, service: "pathfinder-csa-app", ts: Date.now() });
    }

    if (pathname === "/api/auth" && request.method === "POST") {
      const { errorStatus, error, body } = await readJsonBody(request, 4096);
      if (error) return jsonResponse({ ok: false, error }, errorStatus);
      return (await verifyDirectorPin(env, body?.pin))
        ? jsonResponse({ ok: true })
        : jsonResponse({ ok: false, error: "Invalid Code" }, 401);
    }

    if (pathname === "/api/state") {
      if (request.method === "GET") return handleGetState(request, env);
      if (request.method === "PUT") return handlePutState(request, env);
      return jsonResponse({ ok: false, error: "Method not allowed" }, 405);
    }

    if (pathname === "/api/student/register" && request.method === "POST") return handleStudentRegister(request, env);
    if (pathname === "/api/student/login" && request.method === "POST") return handleStudentLogin(request, env);
    if (pathname === "/api/student/logout" && request.method === "POST") {
      const authHeader = request.headers.get("authorization") || "";
      if (authHeader.toLowerCase().startsWith("bearer ")) {
        const th = await sha256Hex(authHeader.slice(7).trim());
        await env.DB.prepare("DELETE FROM student_sessions WHERE token_hash = ?").bind(th).run();
      }
      return jsonResponse({ ok: true });
    }
    if (pathname === "/api/student/requests" && request.method === "GET") {
      const auth = await getStudentFromRequest(request, env);
      if (!auth) return jsonResponse({ ok: false, error: "Unauthorized" }, 401);
      const [reqs, orders] = await Promise.all([
        env.DB.prepare(
          "SELECT id, course_id, amount, method, utr, status, created_at FROM payment_requests WHERE student_id = ? ORDER BY created_at DESC LIMIT 30"
        )
          .bind(auth.student.id)
          .all(),
        env.DB.prepare(
          "SELECT order_id, course_id, amount_paise, status, payment_id, created_at FROM razorpay_orders WHERE student_id = ? ORDER BY created_at DESC LIMIT 20"
        )
          .bind(auth.student.id)
          .all(),
      ]);
      return jsonResponse({ ok: true, requests: reqs.results || [], orders: orders.results || [] });
    }

    if (pathname === "/api/enroll/free" && request.method === "POST") return handleFreeEnroll(request, env);
    if (pathname === "/api/enroll/request" && request.method === "POST") return handleEnrollRequest(request, env);
    if (pathname === "/api/payments/razorpay/order" && request.method === "POST") return handleRazorpayOrder(request, env);
    if (pathname === "/api/payments/razorpay/verify" && request.method === "POST") return handleRazorpayVerify(request, env);
    if (pathname === "/api/payments/razorpay/reconcile" && request.method === "POST") return handleRazorpayReconcile(request, env);
    if (pathname === "/api/payments/razorpay/webhook" && request.method === "POST") return handleRazorpayWebhook(request, env);

    if (pathname === "/api/director/overview" && request.method === "GET") return handleDirectorOverview(request, env);
    if (pathname === "/api/director/enroll" && request.method === "POST") return handleDirectorEnroll(request, env);
    if (pathname === "/api/director/razorpay-refund" && request.method === "POST") return handleDirectorRefund(request, env);
    if (pathname === "/api/director/payment-config" && request.method === "PUT") {
      const pin = request.headers.get("x-director-pin") || "";
      if (!(await verifyDirectorPin(env, pin))) return jsonResponse({ ok: false, error: "Unauthorized" }, 401);
      const { errorStatus, error, body } = await readJsonBody(request);
      if (error) return jsonResponse({ ok: false, error }, errorStatus);
      const cur = await getConfigMap(env, ["payment_config"]);
      let prev = {};
      try { prev = cur.payment_config ? JSON.parse(cur.payment_config) : {}; } catch {}
      const rawQr = typeof body?.qrImageUrl === "string" ? body.qrImageUrl.trim() : null;
      const safeQr =
        rawQr === null
          ? prev.qrImageUrl || ""
          : rawQr === "" || rawQr.startsWith("/api/media/") || rawQr.startsWith("https://")
          ? rawQr
          : prev.qrImageUrl || "";
      const updated = {
        upiId: String(body?.upiId ?? prev.upiId ?? "").trim(),
        payeeName: String(body?.payeeName ?? prev.payeeName ?? "Pathfinder Civil Services Academy").trim(),
        qrImageUrl: safeQr,
        handlingFeePct: Number.isFinite(Number(body?.handlingFeePct)) ? Math.max(0, Math.min(10, Number(body.handlingFeePct))) : Number(prev.handlingFeePct || 0),
        razorpayKeyId: String(body?.razorpayKeyId ?? prev.razorpayKeyId ?? "").trim(),
        razorpayKeySecret:
          typeof body?.razorpayKeySecret === "string" && body.razorpayKeySecret.trim() !== ""
            ? body.razorpayKeySecret.trim()
            : body?.clearSecret
            ? ""
            : prev.razorpayKeySecret || "",
        razorpayWebhookSecret:
          typeof body?.razorpayWebhookSecret === "string" && body.razorpayWebhookSecret.trim() !== ""
            ? body.razorpayWebhookSecret.trim()
            : prev.razorpayWebhookSecret || "",
      };
      await env.DB.prepare(
        "INSERT OR REPLACE INTO app_config (key, value, updated_at) VALUES ('payment_config', ?, ?)"
      )
        .bind(JSON.stringify(updated), Date.now())
        .run();
      return jsonResponse({ ok: true, hasSecret: Boolean(updated.razorpayKeySecret) });
    }
    if (pathname === "/api/director/reset-student-password" && request.method === "POST") {
      const pin = request.headers.get("x-director-pin") || "";
      if (!(await verifyDirectorPin(env, pin))) return jsonResponse({ ok: false, error: "Unauthorized" }, 401);
      const { errorStatus, error, body } = await readJsonBody(request);
      if (error) return jsonResponse({ ok: false, error }, errorStatus);
      const nextPass = String(body?.newPassword || "").trim();
      if (!body?.studentId || nextPass.length < 4) return jsonResponse({ ok: false, error: "Min 4 chars password" }, 400);
      const { hashHex, saltHex } = await hashPassword(nextPass);
      await env.DB.prepare("UPDATE students SET password_hash = ?, password_salt = ? WHERE id = ?")
        .bind(hashHex, saltHex, body.studentId)
        .run();
      return jsonResponse({ ok: true });
    }

    if (pathname === "/api/push/public-key" && request.method === "GET") {
      const cfg = await getConfigMap(env, ["vapid_public_key"]);
      return jsonResponse({ ok: true, publicKey: cfg.vapid_public_key || "" });
    }
    if (pathname === "/api/push/subscribe" && request.method === "POST") {
      const { errorStatus, error, body } = await readJsonBody(request, 8192);
      if (error) return jsonResponse({ ok: false, error }, errorStatus);
      const sub = body?.subscription || body;
      if (!sub?.endpoint || !sub?.keys?.p256dh || !sub?.keys?.auth) {
        return jsonResponse({ ok: false, error: "Invalid push subscription" }, 400);
      }
      const auth = await getStudentFromRequest(request, env);
      await env.DB.prepare(
        "INSERT OR REPLACE INTO push_subscriptions (endpoint, p256dh, auth, student_id, created_at) VALUES (?, ?, ?, ?, ?)"
      )
        .bind(sub.endpoint, sub.keys.p256dh, sub.keys.auth, auth?.student?.id || null, Date.now())
        .run();
      return jsonResponse({ ok: true });
    }
    if (pathname === "/api/push/unsubscribe" && request.method === "POST") {
      const { errorStatus, error, body } = await readJsonBody(request, 4096);
      if (error) return jsonResponse({ ok: false, error }, errorStatus);
      if (body?.endpoint) {
        await env.DB.prepare("DELETE FROM push_subscriptions WHERE endpoint = ?").bind(body.endpoint).run();
      }
      return jsonResponse({ ok: true });
    }
    if (pathname === "/api/push/send" && request.method === "POST") {
      const pin = request.headers.get("x-director-pin") || "";
      if (!(await verifyDirectorPin(env, pin))) return jsonResponse({ ok: false, error: "Unauthorized" }, 401);
      const { errorStatus, error, body } = await readJsonBody(request, 8192);
      if (error) return jsonResponse({ ok: false, error }, errorStatus);
      const title = String(body?.title || "Pathfinder CSA").slice(0, 120);
      const msgBody = String(body?.body || "").slice(0, 300);
      if (!msgBody) return jsonResponse({ ok: false, error: "Notification body required" }, 400);
      const res = await dispatchPushBatch(
        env,
        { title, body: msgBody, url: String(body?.url || "/") },
        Math.max(0, Number(body?.offset || 0)),
        15
      );
      return jsonResponse({ ok: true, ...res });
    }

    if (pathname === "/api/media/init" && request.method === "POST") return handleMediaChunkInit(request, env);
    if (pathname === "/api/media/chunk" && request.method === "POST") return handleMediaChunkPart(request, env, url);
    if (pathname === "/api/media/complete" && request.method === "POST") return handleMediaChunkComplete(request, env);

    if (pathname === "/api/media") {
      if (request.method === "POST") return handlePostMedia(request, env);
      if (request.method === "GET") {
        const pin = request.headers.get("x-director-pin") || "";
        if (!(await verifyDirectorPin(env, pin))) return jsonResponse({ ok: false, error: "Unauthorized" }, 401);
        const rows = await env.DB.prepare(
          "SELECT id, filename, content_type, size, chunk_count, storage, uploaded_at FROM media_index WHERE chunk_count >= 0 ORDER BY uploaded_at DESC LIMIT 100"
        ).all();
        const files = rows.results || [];
        const doUsedBytes = files.filter((f) => f.storage === "do").reduce((a, b) => a + Number(b.size || 0), 0);
        const kvUsedBytes = files.filter((f) => f.storage !== "do").reduce((a, b) => a + Number(b.size || 0), 0);
        return jsonResponse({
          ok: true,
          files,
          usage: {
            doUsedBytes,
            kvUsedBytes,
            doLimitBytes: 5 * 1024 * 1024 * 1024,
            kvLimitBytes: 1024 * 1024 * 1024,
          },
        });
      }
      return jsonResponse({ ok: false, error: "Method not allowed" }, 405);
    }

    if (pathname.startsWith("/api/media/")) {
      const id = decodeURIComponent(pathname.slice("/api/media/".length));
      if (!id || id.includes("/")) return jsonResponse({ ok: false, error: "Invalid media ID" }, 400);
      if (request.method === "GET" || request.method === "HEAD") return handleGetMedia(request, env, ctx, id);
      if (request.method === "DELETE") {
        const pin = request.headers.get("x-director-pin") || "";
        if (!(await verifyDirectorPin(env, pin))) return jsonResponse({ ok: false, error: "Unauthorized" }, 401);
        const row = await env.DB.prepare("SELECT chunk_count, storage FROM media_index WHERE id = ?").bind(id).first();
        if (row?.storage === "do" && env.MEDIA_VAULT) {
          const stub = env.MEDIA_VAULT.get(env.MEDIA_VAULT.idFromName(id));
          await stub.fetch("https://vault/purge", { method: "DELETE" });
        } else {
          const cnt = Math.abs(Number(row?.chunk_count || 0));
          if (cnt > 0) {
            for (let i = 0; i < cnt; i++) {
              await env.MEDIA.delete(`${id}:c:${i}`);
            }
          } else {
            await env.MEDIA.delete(id);
          }
        }
        await env.DB.prepare("DELETE FROM media_index WHERE id = ?").bind(id).run();
        return jsonResponse({ ok: true });
      }
      return jsonResponse({ ok: false, error: "Method not allowed" }, 405);
    }

    if (pathname.startsWith("/api/")) return jsonResponse({ ok: false, error: "Unknown API route" }, 404);
    if (env.ASSETS) return env.ASSETS.fetch(request);
    return new Response("Pathfinder CSA API Ready", { status: 503 });
  },
};
