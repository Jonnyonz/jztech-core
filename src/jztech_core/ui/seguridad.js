/* jztech-core: captcha por prueba de trabajo (ver jztech_core.altcha).
   jzCaptcha(url) pide el desafio, busca el numero y devuelve el texto para mandar en `captcha`.
   Necesita https o localhost (crypto.subtle). */
async function jzCaptcha(url) {
  const r = await fetch(url, { credentials: "same-origin" });
  if (!r.ok) throw new Error("No se pudo pedir el captcha");
  const d = await r.json();
  const enc = new TextEncoder();
  const hex = (b) => Array.from(new Uint8Array(b), (x) => x.toString(16).padStart(2, "0")).join("");
  for (let n = 0; n <= d.maxnumber; n++) {
    if (hex(await crypto.subtle.digest("SHA-256", enc.encode(d.salt + n))) === d.challenge) {
      return btoa(JSON.stringify({ algorithm: d.algorithm, challenge: d.challenge, number: n, salt: d.salt, signature: d.signature }));
    }
  }
  throw new Error("Captcha sin solucion");
}
