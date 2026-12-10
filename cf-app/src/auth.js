const TEXT_ENCODER = new TextEncoder();

export function toHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function fromHex(hex) {
  const clean = String(hex || "").trim();
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export async function sha256Hex(text) {
  const buf = await crypto.subtle.digest("SHA-256", TEXT_ENCODER.encode(String(text ?? "")));
  return toHex(new Uint8Array(buf));
}

export async function constantTimeEqual(a, b) {
  const digestA = new Uint8Array(await crypto.subtle.digest("SHA-256", TEXT_ENCODER.encode(String(a ?? ""))));
  const digestB = new Uint8Array(await crypto.subtle.digest("SHA-256", TEXT_ENCODER.encode(String(b ?? ""))));
  if (typeof crypto.subtle.timingSafeEqual === "function") {
    return crypto.subtle.timingSafeEqual(digestA, digestB);
  }
  let diff = 0;
  for (let i = 0; i < digestA.length; i++) diff |= digestA[i] ^ digestB[i];
  return diff === 0;
}

export function normalizePhone(raw) {
  const digits = String(raw || "").replace(/\D/g, "");
  if (digits.length === 10) return digits;
  if (digits.length === 12 && digits.startsWith("91")) return digits.slice(2);
  if (digits.length === 11 && digits.startsWith("0")) return digits.slice(1);
  return digits.length >= 10 ? digits.slice(-10) : "";
}

export async function hashPassword(password, saltHex = null) {
  const saltBytes = saltHex ? fromHex(saltHex) : crypto.getRandomValues(new Uint8Array(16));
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    TEXT_ENCODER.encode(String(password)),
    "PBKDF2",
    false,
    ["deriveBits"]
  );
  const derived = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: saltBytes, iterations: 10000 },
    keyMaterial,
    256
  );
  return { hashHex: toHex(new Uint8Array(derived)), saltHex: toHex(saltBytes) };
}

export async function verifyPassword(password, storedHashHex, saltHex) {
  const { hashHex } = await hashPassword(password, saltHex);
  return constantTimeEqual(hashHex, storedHashHex);
}

export async function hmacSha256Hex(secret, message) {
  const key = await crypto.subtle.importKey(
    "raw",
    TEXT_ENCODER.encode(String(secret)),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sigBuf = await crypto.subtle.sign("HMAC", key, TEXT_ENCODER.encode(String(message)));
  return toHex(new Uint8Array(sigBuf));
}

export async function verifyRazorpaySignature(orderId, paymentId, signatureHex, keySecret) {
  const expectedHex = await hmacSha256Hex(keySecret, `${orderId}|${paymentId}`);
  return constantTimeEqual(expectedHex, String(signatureHex || "").toLowerCase());
}

export async function verifyRazorpayWebhookSignature(rawBody, signatureHex, webhookSecret) {
  if (!webhookSecret || !signatureHex) return false;
  const expectedHex = await hmacSha256Hex(webhookSecret, rawBody);
  return constantTimeEqual(expectedHex, String(signatureHex).toLowerCase());
}

export function parseCourseAmountInr(feeText) {
  const clean = String(feeText || "").trim().toLowerCase();
  if (!clean || clean.includes("free")) return 0;
  const digits = clean.replace(/[^0-9]/g, "");
  const num = parseInt(digits, 10);
  return Number.isFinite(num) && num > 0 ? num : 0;
}

export async function getStudentFromRequest(request, env) {
  const authHeader = request.headers.get("authorization") || "";
  if (!authHeader.toLowerCase().startsWith("bearer ")) return null;
  const token = authHeader.slice(7).trim();
  if (!token) return null;

  const tokenHash = await sha256Hex(token);
  const now = Date.now();
  const row = await env.DB.prepare(
    "SELECT s.id, s.name, s.phone, s.exam FROM student_sessions ss JOIN students s ON s.id = ss.student_id WHERE ss.token_hash = ? AND ss.expires_at > ?"
  )
    .bind(tokenHash, now)
    .first();
  if (!row) return null;

  const enr = await env.DB.prepare(
    "SELECT course_id FROM enrollments WHERE student_id = ? AND status = 'active'"
  )
    .bind(row.id)
    .all();

  const enrolledIds = (enr.results || []).map((r) => r.course_id);
  return { student: row, enrolledIds };
}

export function filterStateForViewer(rawState, allowedCourseIds, isDirector) {
  if (!rawState || typeof rawState !== "object") return rawState;
  const copy = { ...rawState };
  if (copy.settings && typeof copy.settings === "object") {
    const { directorPin: _pin, ...safeSettings } = copy.settings;
    copy.settings = safeSettings;
  }
  if (isDirector) return copy;

  const freeIds = new Set(["all"]);
  for (const c of copy.courses || []) {
    if (c.isFree === true || parseCourseAmountInr(c.fee) === 0) freeIds.add(c.id);
  }
  for (const id of allowedCourseIds || []) freeIds.add(id);

  const subCourse = new Map((copy.subjects || []).map((s) => [s.id, s.courseId]));
  const chCourse = new Map((copy.chapters || []).map((ch) => [ch.id, ch.courseId || subCourse.get(ch.subjectId)]));

  const itemCourseId = (item) => {
    if (item.courseId && item.courseId !== "") return item.courseId;
    if (item.chapterId && chCourse.has(item.chapterId)) return chCourse.get(item.chapterId);
    if (item.subjectId && subCourse.has(item.subjectId)) return subCourse.get(item.subjectId);
    return "all";
  };

  copy.lectures = (copy.lectures || []).map((v) => {
    const cid = itemCourseId(v);
    if (freeIds.has(cid)) return v;
    const { url: _u, ...rest } = v;
    return { ...rest, url: "", locked: true };
  });

  copy.pdfs = (copy.pdfs || []).map((p) => {
    const cid = itemCourseId(p);
    if (freeIds.has(cid)) return p;
    const { url: _u, ...rest } = p;
    return { ...rest, url: "", locked: true };
  });

  copy.assignments = (copy.assignments || []).map((a) => {
    const cid = itemCourseId(a);
    if (freeIds.has(cid)) return a;
    return { ...a, prompt: "Locked — enroll in batch to view assignment.", locked: true };
  });

  copy.mcqs = (copy.mcqs || []).filter((q) => {
    if (!q.chapterId || q.chapterId === "all") return true;
    const cid = chCourse.get(q.chapterId) || "all";
    return freeIds.has(cid);
  });

  return copy;
}
